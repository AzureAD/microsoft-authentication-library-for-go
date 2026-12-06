// Copyright (c) Microsoft Corporation.
// Licensed under the MIT license.

//go:build go1.27

package accesstokens

import (
	"crypto"
	"crypto/mldsa"
	"crypto/rand"
	"crypto/x509"
	"errors"
	"fmt"

	"github.com/golang-jwt/jwt/v5"
)

// IsMLDSAPublicKey reports whether key is a native ML-DSA public key.
func IsMLDSAPublicKey(key crypto.PublicKey) bool {
	pub, ok := key.(*mldsa.PublicKey)
	return ok && pub != nil
}

// MLDSAMethod returns a private, unregistered JWT method for a matching leaf and signer.
func MLDSAMethod(cert *x509.Certificate, signer crypto.Signer) jwt.SigningMethod {
	if cert == nil || !IsMLDSAPublicKey(cert.PublicKey) || signer == nil {
		return nil
	}
	// Match the key in the actual DER being thumbprinted and sent as x5c.
	// Callers of NewCredFromCert can independently modify Certificate fields.
	leaf, err := x509.ParseCertificate(cert.Raw)
	if err != nil {
		return nil
	}
	pub, ok := leaf.PublicKey.(*mldsa.PublicKey)
	if !ok || !pub.Equal(signer.Public()) {
		return nil
	}
	return mlDSAMethod{pub.Parameters()}
}

type mlDSAMethod struct{ params mldsa.Parameters }

func (m mlDSAMethod) Alg() string { return m.params.String() }

func (m mlDSAMethod) Sign(input string, key any) ([]byte, error) {
	signer, ok := key.(crypto.Signer)
	if !ok {
		return nil, jwt.ErrInvalidKeyType
	}
	// RFC 9964 uses pure ML-DSA over the compact signing input with no context.
	sig, err := signer.Sign(rand.Reader, []byte(input), crypto.Hash(0))
	if err != nil {
		return nil, fmt.Errorf("ML-DSA signer: %w", err)
	}
	if len(sig) != m.params.SignatureSize() {
		return nil, errors.New("ML-DSA signer returned an invalid signature length")
	}
	return sig, nil
}

func (m mlDSAMethod) Verify(input string, signature []byte, key any) error {
	pub, ok := key.(*mldsa.PublicKey)
	if !ok || pub == nil || pub.Parameters() != m.params {
		return jwt.ErrInvalidKeyType
	}
	return mldsa.Verify(pub, []byte(input), signature, nil)
}
