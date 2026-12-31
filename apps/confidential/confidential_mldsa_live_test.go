// Copyright (c) Microsoft Corporation.
// Licensed under the MIT license.

//go:build go1.27 && msal_live_mldsa

package confidential

import (
	"context"
	"crypto"
	"crypto/mldsa"
	"crypto/rand"
	"crypto/x509"
	"encoding/base64"
	"encoding/pem"
	"errors"
	"io"
	"net/http"
	"net/url"
	"os"
	"strings"
	"testing"
	"time"

	verification "github.com/AzureAD/microsoft-authentication-library-for-go/apps/confidential/testdata"
	"github.com/google/uuid"
)

// Run only on a trusted, reviewed checkout. A new client has an empty
// in-memory cache; the transport witnesses a real POST.
func TestLiveMLDSACertificateAssertion(t *testing.T) {
	tenant, id, scope := os.Getenv("MSAL_GO_MLDSA_TENANT_ID"), os.Getenv("MSAL_GO_MLDSA_CLIENT_ID"), os.Getenv("MSAL_GO_MLDSA_SCOPE")
	expected, path := os.Getenv("MSAL_GO_MLDSA_ALGORITHM"), os.Getenv("MSAL_GO_MLDSA_PEM_FILE")
	if _, err := uuid.Parse(tenant); err != nil || len(tenant) != 36 {
		t.Fatal("missing or invalid tenant GUID")
	}
	if _, err := uuid.Parse(id); err != nil || len(id) != 36 || scope == "" || path == "" {
		t.Fatal("live registration missing or invalid; see docs/mldsa-live.md")
	}
	switch expected {
	case "ML-DSA-44", "ML-DSA-65", "ML-DSA-87":
	default:
		t.Fatal("select a registered ML-DSA parameter set for this test")
	}
	// #nosec G304 G703 -- trusted operator supplies the ACL-protected credential path.
	bundle, err := os.ReadFile(path)
	if err != nil {
		t.Fatal("cannot read configured credential file")
	}
	checkLiveCertificate(t, bundle, expected)
	t.Log("certificate loading: PASS")
	certs, key, err := CertFromPEM(bundle, "")
	if err != nil {
		t.Fatal("private-key loading: FAIL (requires native seed-only, unencrypted PKCS#8)")
	}
	cred, err := NewCredFromCert(certs, key)
	if err != nil {
		t.Fatal("private-key/certificate matching: FAIL")
	}
	pub, ok := cred.cert.PublicKey.(*mldsa.PublicKey)
	if !ok || pub.Parameters().String() != expected {
		t.Fatal("credential parameter set mismatch")
	}
	t.Log("private-key access and matching: PASS")
	var challenge [32]byte
	if _, err := rand.Read(challenge[:]); err != nil {
		t.Fatal("cannot generate test challenge")
	}
	sig, err := key.(crypto.Signer).Sign(rand.Reader, challenge[:], crypto.Hash(0))
	if err != nil {
		t.Fatal("native signing: FAIL")
	}
	t.Log("native signing: PASS")
	verification.WithNode(t, cred.cert, challenge[:], sig)
	t.Log("independent verification (Node/OpenSSL, non-assertion challenge): PASS")
	authority := "https://login.microsoftonline.com/" + tenant
	transport := &liveMLDSATransport{endpoint: authority + "/oauth2/v2.0/token", pub: pub}
	transport.CheckRedirect = func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse }
	client, err := New(authority, id, cred, WithHTTPClient(transport), WithInstanceDiscovery(false))
	if err != nil {
		t.Fatal("client initialization: FAIL")
	}
	ctx, cancel := context.WithTimeout(context.Background(), time.Minute)
	defer cancel()
	result, err := client.AcquireTokenByCredential(ctx, []string{scope})
	if err != nil || !transport.posted || result.AccessToken == "" || result.Metadata.TokenSource != TokenSourceIdentityProvider {
		t.Fatal("live ESTS token acquisition: FAIL")
	}
	t.Log("real ESTS token endpoint POST, verified assertion and token acquisition: PASS")
}

func checkLiveCertificate(t *testing.T, bundle []byte, expected string) {
	t.Helper()
	for len(bundle) > 0 {
		block, rest := pem.Decode(bundle)
		if block == nil {
			break
		}
		bundle = rest
		if block.Type != "CERTIFICATE" {
			continue
		}
		cert, err := x509.ParseCertificate(block.Bytes)
		if err != nil {
			t.Fatal("certificate loading: FAIL")
		}
		if pub, ok := cert.PublicKey.(*mldsa.PublicKey); ok && pub.Parameters().String() == expected {
			return
		}
	}
	t.Fatal("certificate loading: expected ML-DSA subject not found")
}

type liveMLDSATransport struct {
	http.Client
	endpoint string
	pub      *mldsa.PublicKey
	posted   bool
}

func (c *liveMLDSATransport) Do(req *http.Request) (*http.Response, error) {
	if req.URL.Scheme != "https" || req.URL.Host != "login.microsoftonline.com" || req.URL.User != nil {
		return nil, errors.New("unexpected live authority")
	}
	if req.Method == http.MethodGet {
		return c.Client.Do(req)
	}
	if req.Method != http.MethodPost || req.URL.String() != c.endpoint || req.GetBody == nil {
		return nil, errors.New("unexpected live request")
	}
	body, err := req.GetBody()
	if err != nil {
		return nil, err
	}
	defer body.Close()
	b, err := io.ReadAll(io.LimitReader(body, 1<<20))
	if err != nil {
		return nil, err
	}
	values, err := url.ParseQuery(string(b))
	if err != nil {
		return nil, errors.New("invalid live request body")
	}
	parts := strings.Split(values.Get("client_assertion"), ".")
	if len(parts) != 3 {
		return nil, errors.New("missing client assertion")
	}
	sig, err := base64.RawURLEncoding.DecodeString(parts[2])
	if err != nil || mldsa.Verify(c.pub, []byte(parts[0]+"."+parts[1]), sig, nil) != nil {
		return nil, errors.New("invalid live assertion signature")
	}
	c.posted = true
	return c.Client.Do(req)
}
