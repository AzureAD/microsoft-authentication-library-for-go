// Copyright (c) Microsoft Corporation.
// Licensed under the MIT license.

//go:build go1.27

package accesstokens

import (
	"crypto"
	"crypto/mldsa"
	"crypto/rand"
	"crypto/x509"
	"encoding/asn1"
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
func MLDSAMethod(cert *x509.Certificate, signer crypto.Signer) (jwt.SigningMethod, error) {
	if cert == nil || !IsMLDSAPublicKey(cert.PublicKey) || signer == nil {
		return nil, errors.New("expected ML-DSA certificate and signer")
	}
	// Match the key in the actual DER being thumbprinted and sent as x5c.
	// Callers of NewCredFromCert can independently modify Certificate fields.
	leaf, err := x509.ParseCertificate(cert.Raw)
	if err != nil {
		return nil, fmt.Errorf("invalid ML-DSA certificate: %w", err)
	}
	pub, ok := leaf.PublicKey.(*mldsa.PublicKey)
	if !ok || !pub.Equal(signer.Public()) {
		return nil, errors.New("ML-DSA key doesn't match certificate")
	}
	if err := validateMLDSAUsage(leaf); err != nil {
		return nil, err
	}
	return mlDSAMethod{pub.Parameters()}, nil
}

func validateMLDSAUsage(leaf *x509.Certificate) error {
	const signing = x509.KeyUsageDigitalSignature | x509.KeyUsageContentCommitment | x509.KeyUsageCertSign | x509.KeyUsageCRLSign
	const forbidden = x509.KeyUsageKeyEncipherment | x509.KeyUsageDataEncipherment | x509.KeyUsageKeyAgreement | x509.KeyUsageEncipherOnly | x509.KeyUsageDecipherOnly
	for _, extension := range leaf.Extensions {
		if extension.Id.Equal(asn1.ObjectIdentifier{2, 5, 29, 15}) &&
			(leaf.KeyUsage&signing == 0 || leaf.KeyUsage&forbidden != 0) {
			return errors.New("ML-DSA certificate key usage does not permit signing exclusively")
		}
	}
	return nil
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
