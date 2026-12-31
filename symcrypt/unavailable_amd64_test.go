// Copyright (c) Microsoft Corporation.
// Licensed under the MIT license.

//go:build msal_incapable && cgo && go1.27 && (windows || linux)

package symcrypt

import (
	"crypto/mldsa"
	"os"
	"strings"
	"testing"
)

// Run only with GOFIPS140=v1.0.0: the native public-key type required by
// crypto/x509 is unavailable. Even explicit SymCrypt cannot bypass that.
func TestUnavailableGoPublicKey(t *testing.T) {
	for _, p := range []mldsa.Parameters{mldsa.MLDSA44(), mldsa.MLDSA65(), mldsa.MLDSA87()} {
		t.Run(p.String(), func(t *testing.T) {
			_, nativeErr := mldsa.GenerateKey(p)
			s, providerErr := Generate(os.Getenv("MSAL_TEST_SYMCRYPT_DLL"), p)
			if nativeErr == nil || providerErr == nil || s != nil ||
				!strings.Contains(nativeErr.Error(), "unavailable") || providerErr.Error() != nativeErr.Error() {
				t.Fatal("expected unavailable Go ML-DSA for both native and explicit provider", nativeErr, providerErr)
			}
		})
	}
}
