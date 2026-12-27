// Copyright (c) Microsoft Corporation.
// Licensed under the MIT license.

package confidential

import (
	"bytes"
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
	"net/http"
	"os"
	"reflect"
	"strings"
	"testing"
	"time"

	"github.com/AzureAD/microsoft-authentication-library-for-go/apps/internal/mock"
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

type ecAssertionFixture struct {
	cred         Credential
	leaf, issuer *x509.Certificate
	alg          string
	width        int
	sendChain    bool
	ids          map[string]bool
}

func TestECDSACertificateAssertion(t *testing.T) {
	for _, profile := range []struct {
		curve elliptic.Curve
		alg   string
		width int
	}{
		{elliptic.P256(), "ES256", 64},
		{elliptic.P384(), "ES384", 96},
		{elliptic.P521(), "ES512", 132},
	} {
		t.Run(profile.alg, func(t *testing.T) {
			key := ecTestKey(t, profile.curve)
			issuer := rsaTestIssuer(t)
			root := ecTestCertificate(t, issuer, nil, nil, x509.KeyUsageCertSign)
			leaf := ecTestCertificate(t, key, root, issuer, x509.KeyUsageDigitalSignature)
			pkcs8, err := x509.MarshalPKCS8PrivateKey(key)
			if err != nil {
				t.Fatal(err)
			}
			for _, block := range []*pem.Block{
				{Type: "PRIVATE KEY", Bytes: pkcs8},
				{Type: "EC PRIVATE KEY", Bytes: mustMarshalECKey(t, key)},
			} {
				t.Run(block.Type, func(t *testing.T) {
					cred := ecCredentialFromPEM(t, root, leaf, block)
					f := ecAssertionFixture{cred, leaf, root, profile.alg, profile.width, block.Type == "EC PRIVATE KEY", map[string]bool{}}
					t.Run("client_credentials", f.clientCredentials)
					t.Run("on_behalf_of", f.onBehalfOf)
					t.Run("authorization_code_and_refresh", f.authCodeAndRefresh)
				})
			}
		})
	}
}

func ecTestKey(t *testing.T, curve elliptic.Curve) *ecdsa.PrivateKey {
	t.Helper()
	key, err := ecdsa.GenerateKey(curve, rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	return key
}

func rsaTestIssuer(t *testing.T) *rsa.PrivateKey {
	t.Helper()
	key, err := rsa.GenerateKey(rand.Reader, 2048)
	if err != nil {
		t.Fatal(err)
	}
	return key
}

func ecCredentialFromPEM(t *testing.T, root, leaf *x509.Certificate, block *pem.Block) Credential {
	t.Helper()
	data := pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: root.Raw})
	data = append(data, pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: leaf.Raw})...)
	certs, private, err := CertFromPEM(append(data, pem.EncodeToMemory(block)...), "")
	if err != nil {
		t.Fatal(err)
	}
	cred, err := NewCredFromCert(certs, private)
	if err != nil {
		t.Fatal(err)
	}
	return cred
}

const ecHost, ecTenant = "login.microsoftonline.com", "tenant"
const ecAuthority = "https://" + ecHost + "/" + ecTenant

func (f ecAssertionFixture) client(t *testing.T) (Client, *mock.Client) {
	t.Helper()
	m := mock.NewClient()
	m.AppendResponse(mock.WithBody(mock.GetTenantDiscoveryBody(ecHost, ecTenant)))
	opts := []Option{WithHTTPClient(m), WithInstanceDiscovery(false)}
	if f.sendChain {
		opts = append(opts, WithX5C())
	}
	c, err := New(ecAuthority, fakeClientID, f.cred, opts...)
	if err != nil {
		t.Fatal(err)
	}
	return c, m
}

func (f ecAssertionFixture) checkRequest(t *testing.T, grant string, fields map[string]string) func(*http.Request) {
	t.Helper()
	return func(r *http.Request) {
		t.Helper()
		if r.Method != http.MethodPost || r.URL.String() != ecAuthority+"/oauth2/v2.0/token" {
			t.Fatalf("unexpected %s %s", r.Method, r.URL)
		}
		if err := r.ParseForm(); err != nil {
			t.Fatal(err)
		}
		if r.PostForm.Get("grant_type") != grant || r.PostForm.Get("client_id") != fakeClientID ||
			r.PostForm.Has("client_secret") || r.PostForm.Get("client_assertion_type") != "urn:ietf:params:oauth:client-assertion-type:jwt-bearer" {
			t.Fatal("incorrect grant or client authentication")
		}
		for k, want := range fields {
			if got := r.PostForm.Get(k); got != want {
				t.Errorf("%s = %q; want %q", k, got, want)
			}
		}
		f.verify(t, r.PostForm.Get("client_assertion"), r.URL.String())
	}
}

func (f ecAssertionFixture) verify(t *testing.T, assertion, endpoint string) {
	t.Helper()
	tok, err := jwt.Parse(assertion, func(*jwt.Token) (interface{}, error) { return f.leaf.PublicKey, nil },
		jwt.WithValidMethods([]string{f.alg}), jwt.WithAudience(endpoint), jwt.WithIssuer(fakeClientID),
		jwt.WithSubject(fakeClientID), jwt.WithExpirationRequired())
	if err != nil {
		t.Fatal(err)
	}
	if len(tok.Signature) != f.width {
		t.Errorf("signature width %d, want %d", len(tok.Signature), f.width)
	}
	digest := sha256.Sum256(f.leaf.Raw)
	want := map[string]interface{}{"alg": f.alg, "typ": "JWT", "x5t#S256": base64.RawURLEncoding.EncodeToString(digest[:])}
	if f.sendChain {
		want["x5c"] = []interface{}{base64.StdEncoding.EncodeToString(f.leaf.Raw), base64.StdEncoding.EncodeToString(f.issuer.Raw)}
	}
	if !reflect.DeepEqual(tok.Header, want) {
		t.Error("unexpected assertion header or certificate chain")
	}
	claims := tok.Claims.(jwt.MapClaims)
	nbf, err := claims.GetNotBefore()
	if err != nil || nbf == nil {
		t.Fatal("missing or invalid nbf")
	}
	exp, err := claims.GetExpirationTime()
	if err != nil || exp == nil || time.Since(nbf.Time) > time.Minute || exp.Sub(nbf.Time) < 10*time.Minute-time.Second || exp.Sub(nbf.Time) > 10*time.Minute {
		t.Fatal("unexpected assertion lifetime")
	}
	id, ok := claims["jti"].(string)
	if !ok || id == "" || f.ids[id] {
		t.Fatal("missing or reused assertion jti")
	}
	f.ids[id] = true
}

func checkECResult(t *testing.T, ar AuthResult, err error, want string, cached bool) {
	t.Helper()
	if err != nil {
		t.Fatal(err)
	}
	if ar.AccessToken != want || (ar.Metadata.TokenSource == TokenSourceCache) != cached {
		t.Fatalf("unexpected token %q, source %v", ar.AccessToken, ar.Metadata.TokenSource)
	}
}

func (f ecAssertionFixture) clientCredentials(t *testing.T) {
	c, m := f.client(t)
	ctx := context.Background()
	check := mock.WithCallback(f.checkRequest(t, "client_credentials", nil))
	m.AppendResponse(check, mock.WithHTTPStatusCode(http.StatusBadRequest), mock.WithBody([]byte(`{"error":"invalid_client"}`)))
	if _, err := c.AcquireTokenByCredential(ctx, tokenScope); err == nil {
		t.Fatal("ignored token endpoint rejection")
	}
	m.AppendResponse(check, mock.WithBody(mock.GetAccessTokenBody("app", "", "", "", 3600, 0)))
	ar, err := c.AcquireTokenByCredential(ctx, tokenScope)
	checkECResult(t, ar, err, "app", false)
	ar, err = c.AcquireTokenByCredential(ctx, tokenScope)
	checkECResult(t, ar, err, "app", true)
	// A claims challenge bypasses the cached access token and requires a fresh assertion.
	m.AppendResponse(mock.WithCallback(f.checkRequest(t, "client_credentials", map[string]string{"claims": clientClaimsA})), mock.WithBody(mock.GetAccessTokenBody("renewed", "", "", "", 3600, 0)))
	ar, err = c.AcquireTokenByCredential(ctx, tokenScope, WithClaims(clientClaimsA))
	checkECResult(t, ar, err, "renewed", false)
}

func (f ecAssertionFixture) onBehalfOf(t *testing.T) {
	c, m := f.client(t)
	check := f.checkRequest(t, "urn:ietf:params:oauth:grant-type:jwt-bearer", map[string]string{"assertion": "user-assertion", "requested_token_use": "on_behalf_of"})
	m.AppendResponse(mock.WithCallback(check), mock.WithBody(mock.GetAccessTokenBody("delegated", "", "", "", 3600, 0)))
	ar, err := c.AcquireTokenOnBehalfOf(context.Background(), "user-assertion", tokenScope)
	checkECResult(t, ar, err, "delegated", false)
	ar, err = c.AcquireTokenOnBehalfOf(context.Background(), "user-assertion", tokenScope)
	checkECResult(t, ar, err, "delegated", true)
}

func (f ecAssertionFixture) authCodeAndRefresh(t *testing.T) {
	c, m := f.client(t)
	ctx := context.Background()
	info := base64.RawStdEncoding.EncodeToString([]byte(`{"uid":"uid","utid":"tenant"}`))
	body := mock.GetAccessTokenBody("initial", mock.GetIDToken(ecTenant, ecAuthority), "refresh", info, 3600, 0)
	m.AppendResponse(mock.WithCallback(f.checkRequest(t, "authorization_code", map[string]string{"code": "code", "redirect_uri": localhost})), mock.WithBody(body))
	ar, err := c.AcquireTokenByAuthCode(ctx, "code", localhost, tokenScope)
	checkECResult(t, ar, err, "initial", false)
	account := WithSilentAccount(ar.Account)
	ar, err = c.AcquireTokenSilent(ctx, tokenScope, account)
	checkECResult(t, ar, err, "initial", true)
	m.AppendResponse(mock.WithCallback(f.checkRequest(t, "refresh_token", map[string]string{"refresh_token": "refresh"})), mock.WithBody(mock.GetAccessTokenBody("refreshed", "", "", "", 3600, 0)))
	ar, err = c.AcquireTokenSilent(ctx, []string{"other-scope"}, account)
	checkECResult(t, ar, err, "refreshed", false)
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
	key := ecTestKey(t, elliptic.P256())
	leaf := ecTestCertificate(t, key, nil, nil, x509.KeyUsageDigitalSignature)
	other := ecTestKey(t, elliptic.P256())
	if _, err := NewCredFromCert([]*x509.Certificate{leaf}, other); err == nil {
		t.Error("accepted mismatched EC key")
	}
	disguised := *ecTestCertificate(t, other, nil, nil, x509.KeyUsageDigitalSignature)
	disguised.PublicKey = &key.PublicKey
	if _, err := NewCredFromCert([]*x509.Certificate{&disguised}, key); err == nil {
		t.Error("accepted EC certificate encoding a different public point")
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
}

func TestECDSACertificateKeyUsage(t *testing.T) {
	key := ecTestKey(t, elliptic.P256())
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
}

func TestECDSASigningFailureBeforeTokenPost(t *testing.T) {
	key := ecTestKey(t, elliptic.P256())
	leaf := ecTestCertificate(t, key, nil, nil, x509.KeyUsageDigitalSignature)
	cred, err := NewCredFromCert([]*x509.Certificate{leaf}, key)
	if err != nil {
		t.Fatal(err)
	}
	c, _ := (ecAssertionFixture{cred: cred}).client(t) // only discovery is queued
	key.D = new(big.Int).Lsh(big.NewInt(1), 256)       // out of range after credential construction
	_, err = c.AcquireTokenByCredential(context.Background(), tokenScope)
	if err == nil || !strings.Contains(err.Error(), "unable to sign JWT") {
		t.Fatalf("expected signing error, got %v", err)
	}
}

// replaceSPKI returns cert's DER with its SubjectPublicKeyInfo replaced. The signature is left stale.
func replaceSPKI(t *testing.T, cert *x509.Certificate, spki []byte) []byte {
	t.Helper()
	var outer struct {
		TBS       asn1.RawValue
		SigAlg    asn1.RawValue
		Signature asn1.BitString
	}
	if _, err := asn1.Unmarshal(cert.Raw, &outer); err != nil {
		t.Fatal(err)
	}
	var fields []asn1.RawValue
	if _, err := asn1.Unmarshal(outer.TBS.FullBytes, &fields); err != nil {
		t.Fatal(err)
	}
	var tbs []byte
	replaced := false
	for _, f := range fields {
		if bytes.Equal(f.FullBytes, cert.RawSubjectPublicKeyInfo) {
			f.FullBytes, replaced = spki, true
		}
		tbs = append(tbs, f.FullBytes...)
	}
	if !replaced {
		t.Fatal("SubjectPublicKeyInfo not found in TBSCertificate")
	}
	outer.TBS = asn1.RawValue{Class: asn1.ClassUniversal, Tag: asn1.TagSequence, IsCompound: true, Bytes: tbs}
	der, err := asn1.Marshal(outer)
	if err != nil {
		t.Fatal(err)
	}
	return der
}

func TestECDSAInvalidEncoding(t *testing.T) {
	key := ecTestKey(t, elliptic.P256())
	leaf := ecTestCertificate(t, key, nil, nil, x509.KeyUsageDigitalSignature)
	for _, params := range [][]byte{
		{0x05, 0x00}, // implicit parameters (NULL)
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
		var err error
		clone.RawSubjectPublicKeyInfo, err = asn1.Marshal(spki)
		if err != nil {
			t.Fatal(err)
		}
		if err := validateECDSACertificate(&clone); err == nil {
			t.Errorf("validateECDSACertificate accepted invalid EC curve parameters %x", params)
		}
		// NewCredFromCert validates the encoded certificate, not the caller's parsed fields.
		clone.Raw = replaceSPKI(t, leaf, clone.RawSubjectPublicKeyInfo)
		if _, err := NewCredFromCert([]*x509.Certificate{&clone}, key); err == nil {
			t.Errorf("accepted invalid EC curve parameters %x", params)
		}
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
	ecKey := ecTestKey(t, elliptic.P256())
	ecIssuer := ecTestCertificate(t, ecKey, nil, nil, x509.KeyUsageCertSign)
	rsaKey := rsaTestIssuer(t)
	rsaLeaf := ecTestCertificate(t, rsaKey, ecIssuer, ecKey, x509.KeyUsageDigitalSignature)
	rsaCred, err := NewCredFromCert([]*x509.Certificate{ecIssuer, rsaLeaf}, rsaKey)
	if err != nil {
		t.Fatal(err)
	}
	if rsaCred.cert == nil || !bytes.Equal(rsaCred.cert.Raw, rsaLeaf.Raw) || len(rsaCred.x5c) != 2 || rsaCred.x5c[0] != base64.StdEncoding.EncodeToString(rsaLeaf.Raw) {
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
