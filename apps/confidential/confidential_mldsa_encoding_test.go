// Copyright (c) Microsoft Corporation.
// Licensed under the MIT license.

package confidential

import (
	"crypto/x509/pkix"
	"encoding/asn1"
	"encoding/pem"
	"strings"
	"testing"
)

func TestMLDSAUnsupportedPKCS8Encoding(t *testing.T) {
	// x509 dispatches on the inner tag before processing the key. Use no key
	// material: tag 04 is expanded-only, 30 is seed+expanded, and 05 is invalid.
	for _, tag := range []byte{4, 48, 5} {
		der, err := asn1.Marshal(struct {
			Version    int
			Algorithm  pkix.AlgorithmIdentifier
			PrivateKey []byte
		}{0, pkix.AlgorithmIdentifier{Algorithm: asn1.ObjectIdentifier{2, 16, 840, 1, 101, 3, 4, 3, 17}}, []byte{tag, 0}})
		if err != nil {
			t.Fatal(err)
		}
		_, _, err = CertFromPEM(pem.EncodeToMemory(&pem.Block{Type: "PRIVATE KEY", Bytes: der}), "")
		if err == nil || !strings.Contains(err.Error(), "Go 1.27+") || !strings.Contains(err.Error(), "seed-only PKCS#8") {
			t.Fatalf("unhelpful ML-DSA error: %v", err)
		}
	}
}
