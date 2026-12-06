// Copyright (c) Microsoft Corporation.
// Licensed under the MIT license.

package confidential

import (
	"context"
	"crypto"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/rsa"
	"crypto/sha256"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/asn1"
	"encoding/base64"
	"encoding/pem"
	"math/big"
	"os"
	"strings"
	"testing"
	"time"

	"github.com/AzureAD/microsoft-authentication-library-for-go/apps/internal/oauth/fake"
	"github.com/AzureAD/microsoft-authentication-library-for-go/apps/internal/oauth/ops/accesstokens"
	"github.com/golang-jwt/jwt/v5"
)

func ecTestCertificate(t *testing.T, key crypto.Signer, parent *x509.Certificate, issuer crypto.Signer, usage x509.KeyUsage) *x509.Certificate {
	t.Helper()
	template := &x509.Certificate{
		SerialNumber: big.NewInt(time.Now().UnixNano()),
		Subject:      pkix.Name{CommonName: "test signing certificate"},
		NotBefore:    time.Now().Add(-time.Hour), NotAfter: time.Now().Add(time.Hour),
		KeyUsage: usage,
	}
	if parent == nil {
		parent, issuer = template, key
	}
	der, err := x509.CreateCertificate(rand.Reader, template, parent, key.Public(), issuer)
	if err != nil {
		t.Fatal(err)
	}
	cert, err := x509.ParseCertificate(der)
	if err != nil {
		t.Fatal(err)
	}
	return cert
}

func TestECDSACertificateAssertion(t *testing.T) {
	for _, tc := range []struct {
		name   string
		curve  elliptic.Curve
		alg    string
		length int
	}{
		{"P256", elliptic.P256(), "ES256", 64},
		{"P384", elliptic.P384(), "ES384", 96},
		{"P521", elliptic.P521(), "ES512", 132},
	} {
		t.Run(tc.name, func(t *testing.T) {
			key, err := ecdsa.GenerateKey(tc.curve, rand.Reader)
			if err != nil {
				t.Fatal(err)
			}
			issuer, err := rsa.GenerateKey(rand.Reader, 2048)
			if err != nil {
				t.Fatal(err)
			}
			issuerCert := ecTestCertificate(t, issuer, nil, nil, x509.KeyUsageCertSign)
			leaf := ecTestCertificate(t, key, issuerCert, issuer, x509.KeyUsageDigitalSignature)
			pkcs8, err := x509.MarshalPKCS8PrivateKey(key)
			if err != nil {
				t.Fatal(err)
			}
			for _, keyBlock := range []*pem.Block{
				{Type: "PRIVATE KEY", Bytes: pkcs8},
				{Type: "EC PRIVATE KEY", Bytes: mustMarshalECKey(t, key)},
			} {
				t.Run(keyBlock.Type, func(t *testing.T) {
					data := append(pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: issuerCert.Raw}), pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: leaf.Raw})...)
					data = append(data, pem.EncodeToMemory(keyBlock)...)
					certs, privateKey, err := CertFromPEM(data, "")
					if err != nil {
						t.Fatal(err)
					}
					cred, err := NewCredFromCert(certs, privateKey)
					if err != nil {
						t.Fatal(err)
					}
					for _, sendChain := range []bool{false, true} {
						opts := []Option{}
						if sendChain {
							opts = append(opts, WithX5C())
						}
						client, err := fakeClient(accesstokens.TokenResponse{
							AccessToken: token, ExpiresOn: time.Now().Add(time.Hour),
							GrantedScopes: accesstokens.Scopes{Slice: tokenScope},
						}, cred, fakeAuthority, opts...)
						if err != nil {
							t.Fatal(err)
						}
						validated := false
						client.base.Token.AccessTokens.(*fake.AccessTokens).ValidateAssertion = func(assertion string) {
							validated = true
							parts := strings.Split(assertion, ".")
							if len(parts) != 3 {
								t.Fatalf("unexpected JWT segments: %d", len(parts))
							}
							sig, err := base64.RawURLEncoding.DecodeString(parts[2])
							if err != nil || len(sig) != tc.length {
								t.Fatalf("signature length %d, error %v; want %d", len(sig), err, tc.length)
							}
							parsed, err := jwt.Parse(assertion, func(tok *jwt.Token) (interface{}, error) {
								if tok.Method.Alg() != tc.alg {
									t.Errorf("algorithm %s, want %s", tok.Method.Alg(), tc.alg)
								}
								return &key.PublicKey, nil
							})
							if err != nil || !parsed.Valid {
								t.Fatalf("invalid assertion: %v", err)
							}
							hash := sha256.Sum256(leaf.Raw)
							if got := parsed.Header["x5t#S256"]; got != base64.RawURLEncoding.EncodeToString(hash[:]) {
								t.Errorf("x5t#S256 = %v", got)
							}
							if _, ok := parsed.Header["x5t"]; ok {
								t.Error("unexpected x5t")
							}
							chain, present := parsed.Header["x5c"]
							if present != sendChain {
								t.Errorf("x5c present = %v, want %v", present, sendChain)
							}
							if present {
								values := chain.([]interface{})
								if len(values) != 2 || values[0] != base64.StdEncoding.EncodeToString(leaf.Raw) || values[1] != base64.StdEncoding.EncodeToString(issuerCert.Raw) {
									t.Errorf("x5c not leaf-first: %v", values)
								}
							}
						}
						if _, err := client.AcquireTokenByCredential(context.Background(), tokenScope); err != nil {
							t.Fatal(err)
						}
						if !validated {
							t.Fatal("assertion wasn't sent through token transport")
						}
					}
				})
			}
		})
	}
}

func mustMarshalECKey(t *testing.T, key *ecdsa.PrivateKey) []byte {
	t.Helper()
	der, err := x509.MarshalECPrivateKey(key)
	if err != nil {
		t.Fatal(err)
	}
	return der
}

func TestECDSACertificateValidation(t *testing.T) {
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	leaf := ecTestCertificate(t, key, nil, nil, x509.KeyUsageDigitalSignature)
	other, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := NewCredFromCert([]*x509.Certificate{leaf}, other); err == nil {
		t.Error("accepted mismatched EC key")
	}
	if _, err := NewCredFromCert([]*x509.Certificate{leaf}, (*ecdsa.PrivateKey)(nil)); err == nil {
		t.Error("accepted nil EC key")
	}
	badScalar := *key
	badScalar.D = new(big.Int).Set(other.D)
	if _, err := NewCredFromCert([]*x509.Certificate{leaf}, &badScalar); err == nil {
		t.Error("accepted EC public key inconsistent with private scalar")
	}
	wrapped := *key
	wrapped.Curve = struct{ elliptic.Curve }{key.Curve}
	wrappedLeaf := *leaf
	wrappedLeaf.PublicKey = &wrapped.PublicKey
	if _, err := NewCredFromCert([]*x509.Certificate{&wrappedLeaf}, &wrapped); err == nil {
		t.Error("accepted a custom curve presenting itself as P-256")
	}
	for _, usage := range []x509.KeyUsage{
		x509.KeyUsageKeyAgreement,
		x509.KeyUsageKeyAgreement | x509.KeyUsageKeyEncipherment,
	} {
		agreement := ecTestCertificate(t, key, nil, nil, usage)
		if _, err := NewCredFromCert([]*x509.Certificate{agreement}, key); err == nil {
			t.Errorf("accepted key agreement certificate without signing usage %d", usage)
		}
	}
	for _, usage := range []x509.KeyUsage{
		0,
		x509.KeyUsageContentCommitment,
		x509.KeyUsageKeyEncipherment,
		x509.KeyUsageKeyAgreement | x509.KeyUsageContentCommitment,
		x509.KeyUsageKeyAgreement | x509.KeyUsageDigitalSignature,
	} {
		cert := ecTestCertificate(t, key, nil, nil, usage)
		if _, err := NewCredFromCert([]*x509.Certificate{cert}, key); err != nil {
			t.Errorf("rejected EC certificate with key usage %d: %v", usage, err)
		}
	}
	for _, params := range [][]byte{
		{0x30, 0x00}, // explicitly encoded parameters, not a named-curve OID
		{0x06, 0x05, 0x2b, 0x81, 0x04, 0x00, 0x0a}, // secp256k1
		{0x06, 0x05, 0x2b, 0x81, 0x04, 0x00, 0x22}, // P-384 OID on a P-256 key
		{0x06, 0x02, 0x2a},                         // truncated OID
	} {
		clone := *leaf
		var spki struct {
			Algorithm struct {
				Algorithm  asn1.ObjectIdentifier
				Parameters asn1.RawValue
			}
			PublicKey asn1.BitString
		}
		if _, err := asn1.Unmarshal(leaf.RawSubjectPublicKeyInfo, &spki); err != nil {
			t.Fatal(err)
		}
		spki.Algorithm.Parameters = asn1.RawValue{FullBytes: params}
		clone.RawSubjectPublicKeyInfo, err = asn1.Marshal(spki)
		if err != nil {
			t.Fatal(err)
		}
		if _, err := NewCredFromCert([]*x509.Certificate{&clone}, key); err == nil {
			t.Errorf("accepted invalid EC curve parameters %x", params)
		}
		certPEM := pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: leaf.Raw})
		if _, _, err := CertFromPEM(append(certPEM, pem.EncodeToMemory(&pem.Block{Type: "EC PRIVATE KEY", Bytes: []byte("invalid")})...), ""); err == nil {
			t.Error("accepted invalid SEC1 EC private key")
		}
		sec1 := pem.EncodeToMemory(&pem.Block{Type: "EC PRIVATE KEY", Bytes: mustMarshalECKey(t, key)})
		if _, _, err := CertFromPEM(append(append(certPEM, sec1...), sec1...), ""); err == nil {
			t.Error("accepted duplicate SEC1 private keys")
		}
	}
}

func TestRSAIssuedECDSAPublicCertificate(t *testing.T) {
	der, err := os.ReadFile("../testdata/test-ecdsa-p256-rsa-issued.cer")
	if err != nil {
		t.Fatal(err)
	}
	cert, err := x509.ParseCertificate(der)
	if err != nil {
		t.Fatal(err)
	}
	if cert.Subject.String() == cert.Issuer.String() {
		t.Fatal("fixture must have a distinct RSA issuer")
	}
	if cert.SignatureAlgorithm != x509.SHA256WithRSA || cert.PublicKeyAlgorithm != x509.ECDSA {
		t.Fatalf("unexpected issuer signature or subject key algorithm: %v, %v", cert.SignatureAlgorithm, cert.PublicKeyAlgorithm)
	}
	publicKey, ok := cert.PublicKey.(*ecdsa.PublicKey)
	if !ok || publicKey.Curve != elliptic.P256() {
		t.Fatal("fixture must have a P-256 subject key")
	}
	if err := validateECDSACertificate(cert); err != nil {
		t.Fatalf("RSA-issued P-256 certificate rejected: %v", err)
	}
}

func TestECDSAAuthorityAndMixedRSAChain(t *testing.T) {
	ecKey, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	ecIssuer := ecTestCertificate(t, ecKey, nil, nil, x509.KeyUsageCertSign)
	rsaKey, err := rsa.GenerateKey(rand.Reader, 2048)
	if err != nil {
		t.Fatal(err)
	}
	rsaLeaf := ecTestCertificate(t, rsaKey, ecIssuer, ecKey, x509.KeyUsageDigitalSignature)
	rsaCred, err := NewCredFromCert([]*x509.Certificate{ecIssuer, rsaLeaf}, rsaKey)
	if err != nil {
		t.Fatal(err)
	}
	if rsaCred.cert != rsaLeaf || len(rsaCred.x5c) != 2 || rsaCred.x5c[0] != base64.StdEncoding.EncodeToString(rsaLeaf.Raw) {
		t.Fatal("RSA leaf with EC issuer wasn't selected leaf-first")
	}
	ecLeaf := ecTestCertificate(t, ecKey, nil, nil, x509.KeyUsageDigitalSignature)
	ecCred, err := NewCredFromCert([]*x509.Certificate{ecLeaf}, ecKey)
	if err != nil {
		t.Fatal(err)
	}
	client, err := fakeClient(accesstokens.TokenResponse{
		AccessToken: token, ExpiresOn: time.Now().Add(time.Hour),
		GrantedScopes: accesstokens.Scopes{Slice: tokenScope},
	}, ecCred, "https://fs.msidlab8.com/adfs")
	if err != nil {
		t.Fatal(err)
	}
	validated := false
	client.base.Token.AccessTokens.(*fake.AccessTokens).ValidateAssertion = func(assertion string) {
		validated = true
		parsed, err := jwt.Parse(assertion, func(tok *jwt.Token) (interface{}, error) {
			if tok.Method.Alg() != "ES256" {
				t.Errorf("ADFS EC algorithm = %s, want ES256", tok.Method.Alg())
			}
			return &ecKey.PublicKey, nil
		})
		if err != nil || !parsed.Valid {
			t.Fatalf("ADFS EC assertion: %v", err)
		}
		if _, hasLegacy := parsed.Header["x5t"]; hasLegacy {
			t.Error("ADFS EC assertion has legacy x5t")
		}
	}
	if _, err := client.AcquireTokenByCredential(context.Background(), tokenScope); err != nil {
		t.Fatal(err)
	}
	if !validated {
		t.Fatal("ADFS EC assertion wasn't sent")
	}
}

func TestLiveECDSACertificateAssertion(t *testing.T) {
	tenant, clientID, scope, path := os.Getenv("MSAL_GO_EC_TENANT_ID"), os.Getenv("MSAL_GO_EC_CLIENT_ID"), os.Getenv("MSAL_GO_EC_SCOPE"), os.Getenv("MSAL_GO_EC_PEM_FILE")
	if tenant == "" && clientID == "" && scope == "" && path == "" {
		t.Skip("live EC app registration not configured")
	}
	if tenant == "" || clientID == "" || scope == "" || path == "" {
		t.Fatal("set all MSAL_GO_EC_TENANT_ID, MSAL_GO_EC_CLIENT_ID, MSAL_GO_EC_SCOPE and MSAL_GO_EC_PEM_FILE")
	}
	// #nosec G304 G703 -- this opt-in test reads the PEM file selected by the operator.
	data, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	certs, key, err := CertFromPEM(data, "")
	if err != nil {
		t.Fatal(err)
	}
	ecKey, ok := key.(*ecdsa.PrivateKey)
	if !ok || ecKey.Curve != elliptic.P256() {
		t.Fatal("live credential must contain a P-256 ECDSA private key")
	}
	cred, err := NewCredFromCert(certs, key)
	if err != nil {
		t.Fatal(err)
	}
	client, err := New("https://login.microsoftonline.com/"+tenant, clientID, cred)
	if err != nil {
		t.Fatal(err)
	}
	ctx, cancel := context.WithTimeout(context.Background(), time.Minute)
	defer cancel()
	result, err := client.AcquireTokenByCredential(ctx, []string{scope})
	if err != nil {
		t.Fatal(err)
	}
	if result.AccessToken == "" {
		t.Fatal("empty access token")
	}
}
