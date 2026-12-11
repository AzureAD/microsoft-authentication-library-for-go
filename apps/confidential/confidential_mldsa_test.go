// Copyright (c) Microsoft Corporation.
// Licensed under the MIT license.

//go:build go1.27

// This same public-API suite also runs as a consumer of the versioned module.
package confidential_test

import (
	"context"
	"crypto"
	"crypto/ed25519"
	"crypto/mldsa"
	"crypto/rand"
	"crypto/rsa"
	"crypto/sha256"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/asn1"
	"encoding/base64"
	"encoding/json"
	"encoding/pem"
	"errors"
	"fmt"
	"io"
	"math/big"
	"net/http"
	"os"
	"reflect"
	"strings"
	"testing"
	"time"

	"github.com/AzureAD/microsoft-authentication-library-for-go/apps/confidential"
	verification "github.com/AzureAD/microsoft-authentication-library-for-go/apps/confidential/testdata"
)

const (
	authority    = "https://login.microsoftonline.com/tenant"
	endpoint     = authority + "/oauth2/v2.0/token"
	clientID     = "synthetic-client"
	appGrant     = "client_credentials"
	codeGrant    = "authorization_code"
	refreshGrant = "refresh_token"
	oboGrant     = "urn:ietf:params:oauth:grant-type:jwt-bearer"
	redirect     = "https://localhost"
)

type fixture struct {
	key        *mldsa.PrivateKey
	provider   crypto.Signer
	leaf, root *x509.Certificate
	params     mldsa.Parameters
}

func check(t *testing.T, err error) {
	t.Helper()
	if err != nil {
		t.Fatal(err)
	}
}

func certificate(t *testing.T, subject, issuer crypto.Signer, root *x509.Certificate, usage x509.KeyUsage, extension []byte) *x509.Certificate {
	t.Helper()
	template := &x509.Certificate{SerialNumber: big.NewInt(1), Subject: pkix.Name{CommonName: "synthetic"}, NotBefore: time.Now().Add(-time.Hour), NotAfter: time.Now().Add(time.Hour), KeyUsage: usage}
	if extension != nil {
		template.ExtraExtensions = []pkix.Extension{{Id: asn1.ObjectIdentifier{2, 5, 29, 15}, Critical: true, Value: extension}}
	}
	if root == nil {
		root = template
	}
	der, err := x509.CreateCertificate(rand.Reader, template, root, subject.Public(), issuer)
	check(t, err)
	cert, err := x509.ParseCertificate(der)
	check(t, err)
	return cert
}

func TestMLDSACertificateAssertion(t *testing.T) {
	issuer, err := rsa.GenerateKey(rand.Reader, 2048)
	check(t, err)
	root := certificate(t, issuer, issuer, nil, x509.KeyUsageCertSign, nil)
	for _, params := range []mldsa.Parameters{mldsa.MLDSA44(), mldsa.MLDSA65(), mldsa.MLDSA87()} {
		t.Run(params.String(), func(t *testing.T) {
			key, err := mldsa.GenerateKey(params)
			check(t, err)
			f := fixture{key: key, leaf: certificate(t, key, issuer, root, x509.KeyUsageDigitalSignature, nil), root: root, params: params}
			t.Run("seed_client_credentials", func(t *testing.T) { f.app(t, false) })
			t.Run("expired_access_token", f.expiry)
			t.Run("opaque_authorization_code_refresh", func(t *testing.T) { f.delegated(t, true) })
			t.Run("opaque_on_behalf_of", func(t *testing.T) { f.obo(t, true) })
			t.Run("invalid_credentials", f.negative)
			t.Run("pem", f.pemErrors)
			t.Run("key_usage", func(t *testing.T) { f.keyUsage(t, issuer) })
		})
	}
}

func (f fixture) bundle() []byte {
	out := pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: f.root.Raw})
	return append(out, pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: f.leaf.Raw})...)
}

func (f fixture) pemErrors(t *testing.T) {
	if _, _, err := confidential.CertFromPEM(f.bundle(), ""); err == nil {
		t.Fatal("accepted missing private key")
	}
	encrypted := pem.EncodeToMemory(&pem.Block{Type: "ENCRYPTED PRIVATE KEY", Bytes: []byte{0}})
	if _, _, err := confidential.CertFromPEM(append(f.bundle(), encrypted...), ""); err == nil || !strings.Contains(err.Error(), "encrypted PKCS#8") {
		t.Fatal("encrypted private key was not identified")
	}
}

type opaqueSigner struct {
	crypto.Signer
	signErr error
}

func (s opaqueSigner) Sign(r io.Reader, b []byte, o crypto.SignerOpts) ([]byte, error) {
	if s.signErr != nil {
		return nil, s.signErr
	}
	return s.Signer.Sign(r, b, o)
}

type witness struct {
	fixture
	t     *testing.T
	grant string
	chain bool
	exp   int64
	ids   map[string]bool
	posts int
}

func (*witness) CloseIdleConnections() {}

func (w *witness) Do(r *http.Request) (*http.Response, error) {
	var payload string
	switch r.Method {
	case http.MethodGet:
		if !strings.HasSuffix(r.URL.Path, "/.well-known/openid-configuration") {
			w.t.Fatal("unexpected discovery path")
		}
		payload = `{"token_endpoint":"` + endpoint + `","issuer":"` + authority + `/v2.0","authorization_endpoint":"` + authority + `/oauth2/v2.0/authorize"}`
	case http.MethodPost:
		w.posts++
		if r.URL.String() != endpoint || w.grant == "" {
			w.t.Fatal("unexpected token POST")
		}
		w.validateForm(r)
		payload = w.tokenResponse()
	default:
		w.t.Fatal("unexpected HTTP method")
	}
	return &http.Response{StatusCode: http.StatusOK, Header: http.Header{"Content-Type": {"application/json"}}, Body: io.NopCloser(strings.NewReader(payload)), Request: r}, nil
}

func (w *witness) tokenResponse() string {
	extra := ""
	if w.grant == codeGrant {
		info := base64.RawStdEncoding.EncodeToString([]byte(`{"uid":"uid","utid":"tenant"}`))
		id := base64.RawURLEncoding.EncodeToString([]byte(`{"tid":"tenant","iss":"` + authority + `"}`))
		extra = `,"refresh_token":"refresh","client_info":"` + info + `","id_token":"header.` + id + `.signature"`
	}
	return fmt.Sprintf(`{"token_type":"Bearer","access_token":"synthetic-%d","expires_on":%d%s}`, w.posts, w.exp, extra)
}

func (w *witness) validateForm(r *http.Request) {
	t := w.t
	check(t, r.ParseForm())
	values := r.PostForm
	want := map[string]string{"grant_type": w.grant, "client_id": clientID, "client_assertion_type": "urn:ietf:params:oauth:client-assertion-type:jwt-bearer"}
	switch w.grant {
	case codeGrant:
		want["code"], want["redirect_uri"] = "code", redirect
	case oboGrant:
		want["assertion"], want["requested_token_use"] = "user-assertion", "on_behalf_of"
	case refreshGrant:
		want[refreshGrant] = "refresh"
	}
	for k, v := range want {
		if values.Get(k) != v {
			t.Fatalf("incorrect %s form parameter", k)
		}
	}
	if values.Has("client_secret") {
		t.Fatal("unexpected secret")
	}
	parts := strings.Split(values.Get("client_assertion"), ".")
	if len(parts) != 3 {
		t.Fatal("invalid compact JWS")
	}
	decode := func(s string) []byte {
		b, err := base64.RawURLEncoding.Strict().DecodeString(s)
		check(t, err)
		return b
	}
	w.validateHeader(decode(parts[0]))
	w.validateClaims(decode(parts[1]))
	w.verify([]byte(parts[0]+"."+parts[1]), decode(parts[2]))
}

func (w *witness) validateHeader(b []byte) {
	var got map[string]any
	check(w.t, json.Unmarshal(b, &got))
	hash := sha256.Sum256(w.leaf.Raw)
	want := map[string]any{"alg": w.params.String(), "typ": "JWT", "x5t#S256": base64.RawURLEncoding.EncodeToString(hash[:])}
	if w.chain {
		want["x5c"] = []any{base64.StdEncoding.EncodeToString(w.leaf.Raw), base64.StdEncoding.EncodeToString(w.root.Raw)}
	}
	if !reflect.DeepEqual(got, want) {
		w.t.Fatal("incorrect protected header or leaf-first x5c")
	}
}

func (w *witness) validateClaims(b []byte) {
	var c struct {
		Aud, Iss, Sub, Jti string
		Exp, Nbf           int64
	}
	check(w.t, json.Unmarshal(b, &c))
	if c.Aud != endpoint || c.Iss != clientID || c.Sub != clientID || c.Jti == "" || w.ids[c.Jti] {
		w.t.Fatal("incorrect assertion identity, audience or reused JTI")
	}
	now := time.Now().Unix()
	if c.Exp-c.Nbf < 599 || c.Exp-c.Nbf > 600 || c.Nbf > now || c.Exp <= now {
		w.t.Fatal("incorrect assertion lifetime")
	}
	w.ids[c.Jti] = true
}

func (w *witness) verify(input, sig []byte) {
	pub := w.leaf.PublicKey.(*mldsa.PublicKey)
	if len(sig) != w.params.SignatureSize() {
		w.t.Fatal("wrong raw signature length")
	}
	check(w.t, mldsa.Verify(pub, input, sig, nil))
	if os.Getenv("MSAL_GO_VERIFY_WITH_NODE") == "1" {
		verification.WithNode(w.t, w.leaf, input, sig)
	}
	if mldsa.Verify(pub, input, sig, &mldsa.Options{Context: "other"}) == nil {
		w.t.Fatal("wrong context verified")
	}
	input[0] ^= 1
	if mldsa.Verify(pub, input, sig, nil) == nil {
		w.t.Fatal("modified input verified")
	}
	input[0] ^= 1
	sig[0] ^= 1
	if mldsa.Verify(pub, input, sig, nil) == nil {
		w.t.Fatal("modified signature verified")
	}
}

func (f fixture) client(t *testing.T, chain bool) (confidential.Client, *witness) {
	t.Helper()
	certs := []*x509.Certificate{f.root, f.leaf}
	var key crypto.PrivateKey = f.provider
	if f.provider == nil {
		der, err := x509.MarshalPKCS8PrivateKey(f.key)
		check(t, err)
		bundle := append(f.bundle(), pem.EncodeToMemory(&pem.Block{Type: "PRIVATE KEY", Bytes: der})...)
		certs, key, err = confidential.CertFromPEM(bundle, "")
		check(t, err)
		if chain {
			key = opaqueSigner{Signer: key.(crypto.Signer)}
		}
	}
	cred, err := confidential.NewCredFromCert(certs, key)
	check(t, err)
	w := &witness{fixture: f, t: t, chain: chain, exp: time.Now().Add(time.Hour).Unix(), ids: map[string]bool{}}
	opts := []confidential.Option{confidential.WithHTTPClient(w), confidential.WithInstanceDiscovery(false)}
	if chain {
		opts = append(opts, confidential.WithX5C())
	}
	client, err := confidential.New(authority, clientID, cred, opts...)
	check(t, err)
	return client, w
}

func (w *witness) result(post int, cached bool) func(confidential.AuthResult, error) confidential.AuthResult {
	return func(ar confidential.AuthResult, err error) confidential.AuthResult {
		check(w.t, err)
		source := confidential.TokenSourceIdentityProvider
		if cached {
			source = confidential.TokenSourceCache
		}
		if ar.Metadata.TokenSource != source || w.posts != post || ar.AccessToken != fmt.Sprintf("synthetic-%d", post) || ar.ExpiresOn.Unix() != w.exp {
			w.t.Fatal("unexpected access token, source, exact expiry or POST count")
		}
		return ar
	}
}

func (f fixture) app(t *testing.T, chain bool) {
	c, w := f.client(t, chain)
	s := []string{"scope"}
	w.grant = appGrant
	w.result(1, false)(c.AcquireTokenByCredential(t.Context(), s))
	w.result(1, true)(c.AcquireTokenByCredential(t.Context(), s))
	w.result(2, false)(c.AcquireTokenByCredential(t.Context(), s, confidential.WithClaims(`{"access_token":{}}`)))
}

func (f fixture) delegated(t *testing.T, chain bool) {
	c, w := f.client(t, chain)
	s := []string{"scope"}
	w.grant = codeGrant
	ar := w.result(1, false)(c.AcquireTokenByAuthCode(t.Context(), "code", redirect, s))
	account := confidential.WithSilentAccount(ar.Account)
	w.result(1, true)(c.AcquireTokenSilent(t.Context(), s, account))
	w.grant = refreshGrant
	w.result(2, false)(c.AcquireTokenSilent(t.Context(), []string{"other-scope"}, account))
}

func (f fixture) expiry(t *testing.T) {
	c, w := f.client(t, false)
	s := []string{"scope"}
	w.grant = appGrant
	w.exp = time.Now().Add(-time.Second).Unix()
	w.result(1, false)(c.AcquireTokenByCredential(t.Context(), s))
	w.exp = time.Now().Add(time.Hour).Unix()
	w.result(2, false)(c.AcquireTokenByCredential(t.Context(), s))
	w.result(2, true)(c.AcquireTokenByCredential(t.Context(), s))
}

func (f fixture) obo(t *testing.T, chain bool) {
	c, w := f.client(t, chain)
	s := []string{"scope"}
	w.grant = oboGrant
	w.result(1, false)(c.AcquireTokenOnBehalfOf(t.Context(), "user-assertion", s))
	w.result(1, true)(c.AcquireTokenOnBehalfOf(t.Context(), "user-assertion", s))
}

func (f fixture) attempt(t *testing.T, cert *x509.Certificate, key crypto.PrivateKey, w *witness) error {
	cred, err := confidential.NewCredFromCert([]*x509.Certificate{cert}, key)
	if err != nil {
		return err
	}
	client, err := confidential.New(authority, clientID, cred, confidential.WithHTTPClient(w), confidential.WithInstanceDiscovery(false))
	if err != nil {
		return err
	}
	_, err = client.AcquireTokenByCredential(context.Background(), []string{"scope"})
	return err
}

func (f fixture) negative(t *testing.T) {
	other, err := mldsa.GenerateKey(f.params)
	check(t, err)
	disguised := *f.leaf
	disguised.PublicKey = other.Public()
	_, unsupported, err := ed25519.GenerateKey(rand.Reader)
	check(t, err)
	denied := errors.New("provider denied signing")
	for _, tc := range []struct {
		name  string
		cert  *x509.Certificate
		key   crypto.PrivateKey
		cause error
	}{
		{"mismatch", f.leaf, other, nil},
		{"forged_field", &disguised, other, nil},
		{"typed_nil", f.leaf, (*mldsa.PrivateKey)(nil), nil},
		{"unsupported", f.leaf, unsupported, nil},
		{"signing_failure", f.leaf, opaqueSigner{f.key, denied}, denied},
	} {
		t.Run(tc.name, func(t *testing.T) {
			w := &witness{t: t}
			err := f.attempt(t, tc.cert, tc.key, w)
			if err == nil || w.posts != 0 || tc.cause != nil && !errors.Is(err, tc.cause) {
				t.Fatal("credential was not rejected before POST with the expected cause")
			}
		})
	}
}

func (f fixture) keyUsage(t *testing.T, issuer crypto.Signer) {
	const ds = x509.KeyUsageDigitalSignature
	for _, tc := range []struct {
		name      string
		usage     x509.KeyUsage
		extension []byte
		valid     bool
	}{
		{"absent", 0, nil, true},
		{"digital_signature", ds, nil, true},
		{"content_commitment", x509.KeyUsageContentCommitment, nil, true},
		{"cert_sign", x509.KeyUsageCertSign, nil, true},
		{"crl_sign", x509.KeyUsageCRLSign, nil, true},
		{"multiple_signing", ds | x509.KeyUsageCertSign, nil, true},
		{"empty", 0, []byte{3, 1, 0}, false},
		{"unknown_only", 0, []byte{3, 3, 6, 0, 0x40}, false},
		{"encipherment_only", x509.KeyUsageKeyEncipherment, nil, false},
		{"agreement_only", x509.KeyUsageKeyAgreement, nil, false},
		{"sign_and_encipher", ds | x509.KeyUsageKeyEncipherment, nil, false},
		{"sign_and_data_encipher", ds | x509.KeyUsageDataEncipherment, nil, false},
		{"sign_and_agree", ds | x509.KeyUsageKeyAgreement, nil, false},
		{"sign_and_encipher_only", ds | x509.KeyUsageEncipherOnly, nil, false},
		{"sign_and_decipher_only", ds | x509.KeyUsageDecipherOnly, nil, false},
	} {
		t.Run(tc.name, func(t *testing.T) {
			cert := certificate(t, f.key, issuer, f.root, tc.usage, tc.extension)
			if tc.valid {
				_, err := confidential.NewCredFromCert([]*x509.Certificate{cert}, f.key)
				check(t, err)
				return
			}
			// A caller's mutable fields must not override the KU encoded in the leaf.
			cert.KeyUsage, cert.Extensions = ds, nil
			w := &witness{t: t}
			err := f.attempt(t, cert, f.key, w)
			if err == nil || !strings.Contains(err.Error(), "key usage") || w.posts != 0 {
				t.Fatal("invalid KU was not rejected before token POST")
			}
		})
	}
}
