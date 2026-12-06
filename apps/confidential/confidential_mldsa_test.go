// Copyright (c) Microsoft Corporation.
// Licensed under the MIT license.

//go:build go1.27

package confidential

import (
	"bytes"
	"context"
	"crypto"
	"crypto/mldsa"
	"crypto/rand"
	"crypto/rsa"
	"crypto/sha256"
	"crypto/x509"
	"encoding/base64"
	"encoding/json"
	"encoding/pem"
	"errors"
	"fmt"
	"io"
	"net/http"
	"os"
	"os/exec"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/AzureAD/microsoft-authentication-library-for-go/apps/internal/mock"
	"github.com/AzureAD/microsoft-authentication-library-for-go/apps/internal/oauth/ops/authority"
)

// opaqueSigner exposes only the provider's public key and signing operation.
type opaqueSigner struct {
	crypto.Signer
	signErr error
}

func (s opaqueSigner) Sign(r io.Reader, message []byte, opts crypto.SignerOpts) ([]byte, error) {
	if s.signErr != nil {
		return nil, s.signErr
	}
	return s.Signer.Sign(r, message, opts)
}

func TestMLDSACertificateAssertion(t *testing.T) {
	issuer, err := rsa.GenerateKey(rand.Reader, 2048)
	if err != nil {
		t.Fatal(err)
	}
	root := ecTestCertificate(t, issuer, nil, nil, x509.KeyUsageCertSign)
	for _, tt := range []struct {
		params mldsa.Parameters
		alg    string
		length int
	}{{mldsa.MLDSA44(), "ML-DSA-44", 2420}, {mldsa.MLDSA65(), "ML-DSA-65", 3309}, {mldsa.MLDSA87(), "ML-DSA-87", 4627}} {
		t.Run(tt.alg, func(t *testing.T) {
			key, err := mldsa.GenerateKey(tt.params)
			if err != nil {
				t.Fatal(err)
			}
			leaf := ecTestCertificate(t, key, root, issuer, x509.KeyUsageDigitalSignature)
			der, err := x509.MarshalPKCS8PrivateKey(key)
			if err != nil {
				t.Fatal(err)
			}
			bundle := pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: root.Raw})
			bundle = append(bundle, pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: leaf.Raw})...)
			certs, parsedKey, err := CertFromPEM(append(bundle, pem.EncodeToMemory(&pem.Block{Type: "PRIVATE KEY", Bytes: der})...), "")
			if err != nil {
				t.Fatal(err)
			}
			if _, _, err := CertFromPEM(bundle, ""); err == nil {
				t.Fatal("accepted missing private key")
			}
			if _, err := NewCredFromCert(certs, (*mldsa.PrivateKey)(nil)); err == nil {
				t.Fatal("accepted nil ML-DSA key")
			}
			other, err := mldsa.GenerateKey(tt.params)
			if err != nil {
				t.Fatal(err)
			}
			if _, err := NewCredFromCert(certs, other); err == nil {
				t.Fatal("accepted mismatched key")
			}
			mislabelled := *leaf
			mislabelled.PublicKey = other.Public()
			if _, err := NewCredFromCert([]*x509.Certificate{&mislabelled}, other); err == nil {
				t.Fatal("matched supplied fields rather than the leaf DER")
			}
			encrypted := pem.EncodeToMemory(&pem.Block{Type: "ENCRYPTED PRIVATE KEY", Bytes: []byte{0}})
			if _, _, err := CertFromPEM(append(bundle, encrypted...), ""); err == nil || !strings.Contains(err.Error(), "encrypted PKCS#8") {
				t.Fatal("encrypted private key was not identified")
			}
			for _, opaque := range []bool{false, true} {
				t.Run(fmt.Sprintf("provider=%t", opaque), func(t *testing.T) {
					signingKey := parsedKey
					if opaque {
						signingKey = opaqueSigner{Signer: key}
					}
					cred, err := NewCredFromCert(certs, signingKey)
					if err != nil {
						t.Fatal(err)
					}
					const host, tenant = "login.microsoftonline.com", "tenant"
					const authority = "https://" + host + "/" + tenant
					const endpoint = authority + "/oauth2/v2.0/token"
					transport := mock.NewClient()
					opts := []Option{WithHTTPClient(transport)}
					if opaque {
						opts = append(opts, WithX5C())
					}
					client, err := New(authority, fakeClientID, cred, opts...)
					if err != nil {
						t.Fatal(err)
					}
					transport.AppendResponse(mock.WithBody(mock.GetInstanceDiscoveryBody(host, tenant)))
					transport.AppendResponse(mock.WithBody(mock.GetTenantDiscoveryBody(host, tenant)))
					var ids []string
					check := func(req *http.Request) {
						if req.URL.String() != endpoint || req.Method != http.MethodPost {
							t.Fatal("not a token endpoint POST")
						}
						if err := req.ParseForm(); err != nil {
							t.Fatal(err)
						}
						if req.PostForm.Get("grant_type") != "client_credentials" || req.PostForm.Get("client_assertion_type") != "urn:ietf:params:oauth:client-assertion-type:jwt-bearer" {
							t.Fatal("wrong client authentication")
						}
						parts := strings.Split(req.PostForm.Get("client_assertion"), ".")
						if len(parts) != 3 {
							t.Fatal("invalid compact JWS")
						}
						decode := func(s string) []byte {
							b, err := base64.RawURLEncoding.Strict().DecodeString(s)
							if err != nil {
								t.Fatal(err)
							}
							return b
						}
						var h struct {
							Alg, Typ string
							Thumb    string   `json:"x5t#S256"`
							Legacy   string   `json:"x5t"`
							Chain    []string `json:"x5c"`
						}
						if err := json.Unmarshal(decode(parts[0]), &h); err != nil {
							t.Fatal(err)
						}
						hash := sha256.Sum256(leaf.Raw)
						if h.Alg != tt.alg || h.Typ != "JWT" || h.Thumb != base64.RawURLEncoding.EncodeToString(hash[:]) || h.Legacy != "" {
							t.Fatal("incorrect protected header")
						}
						var chain []string
						if opaque {
							chain = []string{base64.StdEncoding.EncodeToString(leaf.Raw), base64.StdEncoding.EncodeToString(root.Raw)}
						}
						if !slices.Equal(h.Chain, chain) {
							t.Fatal("incorrect x5c")
						}
						var claims struct {
							Aud, Sub, Iss, Jti string
							Exp, Nbf           int64
						}
						if err := json.Unmarshal(decode(parts[1]), &claims); err != nil {
							t.Fatal(err)
						}
						if claims.Aud != endpoint || claims.Sub != fakeClientID || claims.Iss != fakeClientID || claims.Jti == "" || slices.Contains(ids, claims.Jti) || claims.Exp-claims.Nbf < 599 || claims.Exp-claims.Nbf > 601 || claims.Nbf > time.Now().Unix() || claims.Exp <= time.Now().Unix() {
							t.Fatal("incorrect or reused assertion claims")
						}
						ids = append(ids, claims.Jti)
						input, sig := []byte(parts[0]+"."+parts[1]), decode(parts[2])
						pub := leaf.PublicKey.(*mldsa.PublicKey)
						if len(sig) != tt.length || mldsa.Verify(pub, input, sig, nil) != nil {
							t.Fatal("invalid pure ML-DSA signature")
						}
						if os.Getenv("MSAL_GO_VERIFY_WITH_NODE") == "1" && !opaque && len(ids) == 1 {
							verifyMLDSAWithNode(t, leaf, input, sig)
						}
						if mldsa.Verify(pub, input, sig, &mldsa.Options{Context: "other"}) == nil {
							t.Fatal("wrong context verified")
						}
						input[0] ^= 1
						if mldsa.Verify(pub, input, sig, nil) == nil {
							t.Fatal("tampered input verified")
						}
						input[0] ^= 1
						sig[0] ^= 1
						if mldsa.Verify(pub, input, sig, nil) == nil {
							t.Fatal("tampered signature verified")
						}
					}
					queueToken := func() {
						transport.AppendResponse(mock.WithBody(mock.GetAccessTokenBody("fake", "", "", "", 3600, 0)), mock.WithCallback(check))
					}
					queueToken()
					ctx := context.Background()
					if _, err := client.AcquireTokenByCredential(ctx, tokenScope); err != nil {
						t.Fatal(err)
					}
					result, err := client.AcquireTokenByCredential(ctx, tokenScope)
					if err != nil || result.Metadata.TokenSource != TokenSourceCache || len(ids) != 1 {
						t.Fatalf("cache hit: %v", err)
					}
					queueToken()
					if _, err := client.AcquireTokenByCredential(ctx, tokenScope, WithClaims(`{"access_token":{}}`)); err != nil {
						t.Fatal(err)
					}
					if len(ids) != 2 {
						t.Fatal("missing fresh assertion")
					}
				})
			}
			denied := errors.New("provider denied signing")
			cred, err := NewCredFromCert(certs, opaqueSigner{key, denied})
			if err != nil {
				t.Fatal(err)
			}
			internal, err := cred.toInternal()
			if err != nil {
				t.Fatal(err)
			}
			if _, err := internal.JWT(context.Background(), authority.AuthParams{}); !errors.Is(err, denied) {
				t.Fatalf("signer access failure not preserved: %v", err)
			}
		})
	}
}

// Only public verification material is passed to the independent OpenSSL backend.
func verifyMLDSAWithNode(t *testing.T, leaf *x509.Certificate, input, sig []byte) {
	t.Helper()
	cmd := exec.Command("node", "testdata/verify_mldsa.cjs")
	var stdin bytes.Buffer
	for _, b := range [][]byte{leaf.Raw, input, sig} {
		fmt.Fprintln(&stdin, base64.StdEncoding.EncodeToString(b))
	}
	cmd.Stdin = &stdin
	if err := cmd.Run(); err != nil {
		t.Fatalf("independent Node/OpenSSL verification failed: %v", err)
	}
}
