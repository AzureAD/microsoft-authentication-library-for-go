// Copyright (c) Microsoft Corporation.
// Licensed under the MIT license.

//go:build cgo && go1.27 && (windows || linux)

package symcrypt

import (
	"crypto"
	"crypto/mldsa"
	"crypto/rand"
	"os"
	"path/filepath"
	"sync"
	"testing"
)

func TestImportAndClose(t *testing.T) {
	dll := os.Getenv("MSAL_TEST_SYMCRYPT_DLL")
	for _, p := range []mldsa.Parameters{mldsa.MLDSA44(), mldsa.MLDSA65(), mldsa.MLDSA87()} {
		t.Run(p.String(), func(t *testing.T) { checkImportedKey(t, p, dll) })
	}
}

func checkImportedKey(t *testing.T, p mldsa.Parameters, dll string) {
	t.Helper()
	seed := make([]byte, mldsa.PrivateKeySize)
	rand.Read(seed)
	ref, err := mldsa.NewPrivateKey(p, seed)
	if err != nil {
		t.Fatal(err)
	}
	s, err := NewFromSeed(dll, p, seed)
	clear(seed)
	if err != nil {
		t.Fatal(err)
	}
	defer s.Close()
	if !ref.PublicKey().Equal(s.Public()) {
		t.Fatal("imported public key mismatch")
	}
	sig, err := s.Sign(nil, nil, &mldsa.Options{})
	if err != nil || mldsa.Verify(ref.PublicKey(), nil, sig, nil) != nil {
		t.Fatal("empty message did not verify", err)
	}
	for _, opts := range []crypto.SignerOpts{crypto.SHA256, &mldsa.Options{Context: "other"}, (*mldsa.Options)(nil), nil} {
		if _, err := s.Sign(nil, nil, opts); err == nil {
			t.Fatal("accepted unsupported signer options")
		}
	}
	checkConcurrentClose(t, s, ref.PublicKey())
}

func checkConcurrentClose(t *testing.T, s *Signer, public *mldsa.PublicKey) {
	t.Helper()
	handle := *s
	message := []byte("public message")
	var wg sync.WaitGroup
	for range 8 {
		wg.Go(func() {
			sig, err := handle.Sign(nil, message, crypto.Hash(0))
			if err == nil && mldsa.Verify(public, message, sig, nil) != nil {
				t.Error("invalid concurrent signature")
			}
		})
	}
	s.Close()
	wg.Wait()
	if _, err := handle.Sign(nil, nil, crypto.Hash(0)); err == nil {
		t.Fatal("copy retained a released key")
	}
}

func TestRejectInvalidInputs(t *testing.T) {
	p := mldsa.MLDSA44()
	if _, err := Generate(libraryName, p); err == nil {
		t.Fatal("accepted relative DLL path")
	}
	path := filepath.Join(t.TempDir(), libraryName)
	if err := os.WriteFile(path, []byte("not the pinned DLL"), 0600); err != nil {
		t.Fatal(err)
	}
	if _, err := Generate(path, p); err == nil {
		t.Fatal("accepted unpinned DLL")
	}
	dll := os.Getenv("MSAL_TEST_SYMCRYPT_DLL")
	if _, err := NewFromSeed(dll, p, nil); err == nil {
		t.Fatal("absent seed must not generate a key")
	}
	if _, err := Generate(dll, mldsa.Parameters{}); err == nil {
		t.Fatal("accepted unspecified parameter set")
	}
}
