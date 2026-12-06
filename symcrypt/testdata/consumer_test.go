// Copyright (c) Microsoft Corporation.
// Licensed under the MIT license.

package confidential_test

import (
	"crypto/mldsa"
	"crypto/rand"
	"crypto/rsa"
	"crypto/x509"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/AzureAD/microsoft-authentication-library-for-go/apps/confidential"
	"github.com/AzureAD/microsoft-authentication-library-for-go/symcrypt"
)

// The external consumer compiles this with the SDK's public-API witness suite.
func TestSymCryptCertificateAssertion(t *testing.T) {
	dll := os.Getenv("MSAL_TEST_SYMCRYPT_DLL")
	issuer, err := rsa.GenerateKey(rand.Reader, 2048)
	check(t, err)
	root := certificate(t, issuer, issuer, nil, x509.KeyUsageCertSign, nil)
	for _, p := range []mldsa.Parameters{mldsa.MLDSA44(), mldsa.MLDSA65(), mldsa.MLDSA87()} {
		t.Run(p.String(), func(t *testing.T) {
			s, err := symcrypt.Generate(dll, p)
			check(t, err)
			defer s.Close()
			leaf := certificate(t, s, issuer, root, x509.KeyUsageDigitalSignature, nil)
			f := fixture{provider: s, leaf: leaf, root: root, params: p}
			for _, chain := range []bool{false, true} {
				t.Run(fmt.Sprintf("x5c_%t", chain), func(t *testing.T) {
					t.Run("client_credentials", func(t *testing.T) { f.app(t, chain) })
					t.Run("authorization_code_refresh", func(t *testing.T) { f.delegated(t, chain) })
					t.Run("on_behalf_of", func(t *testing.T) { f.obo(t, chain) })
				})
			}
			t.Run("native_loader_boundary", func(t *testing.T) {
				// A genuine provider-generated key can't be exported as a Go
				// PKCS#8 key or recovered by the SDK from its public-only PEM.
				if _, err := x509.MarshalPKCS8PrivateKey(s); err == nil {
					t.Fatal("opaque key unexpectedly serialized")
				}
				if _, _, err := confidential.CertFromPEM(f.bundle(), ""); err == nil {
					t.Fatal("public chain unexpectedly yielded a private key")
				}
			})
			t.Run("invalid_assets", func(t *testing.T) { checkAssets(t, f, dll) })
			t.Run("invalid_credentials", func(t *testing.T) { checkProviderRejection(t, f, dll, s) })
		})
	}
}

func checkProviderRejection(t *testing.T, f fixture, dll string, s *symcrypt.Signer) {
	t.Helper()
	other, err := symcrypt.Generate(dll, f.params)
	check(t, err)
	defer other.Close()
	w := &witness{t: t}
	if err := f.attempt(t, f.leaf, other, w); err == nil || w.posts != 0 {
		t.Fatal("mismatched provider accepted")
	}
	forged := *f.leaf
	forged.PublicKey = other.Public()
	if err := f.attempt(t, &forged, other, w); err == nil || w.posts != 0 {
		t.Fatal("forged certificate fields accepted")
	}
	malformed := *f.leaf
	malformed.Raw = []byte{0x30, 0x7f}
	if err := f.attempt(t, &malformed, s, w); err == nil || w.posts != 0 {
		t.Fatal("malformed certificate accepted")
	}
	s.Close()
	if err := f.attempt(t, f.leaf, s, w); err == nil || w.posts != 0 {
		t.Fatal("closed provider did not fail before token POST")
	}
}

func checkAssets(t *testing.T, f fixture, path string) {
	t.Helper()
	bad := filepath.Join(t.TempDir(), filepath.Base(path))
	w := &witness{t: t}
	try := func() error {
		s, err := symcrypt.Generate(bad, f.params)
		if err != nil {
			return err
		}
		defer s.Close()
		return f.attempt(t, f.leaf, s, w)
	}
	if err := try(); !os.IsNotExist(err) || w.posts != 0 {
		t.Fatal("missing module did not fail before POST", err)
	}
	data, err := os.ReadFile(path)
	check(t, err)
	data[len(data)-1] ^= 1
	check(t, os.WriteFile(bad, data, 0600))
	if err := try(); err == nil || !strings.Contains(err.Error(), "SHA-256") || w.posts != 0 {
		t.Fatal("tampered module did not fail digest verification before POST", err)
	}
}
