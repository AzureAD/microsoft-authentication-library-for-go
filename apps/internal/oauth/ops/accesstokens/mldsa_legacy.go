// Copyright (c) Microsoft Corporation.
// Licensed under the MIT license.

//go:build !go1.27

package accesstokens

import (
	"crypto"
	"crypto/x509"

	"github.com/golang-jwt/jwt/v5"
)

// MLDSAMethod is unavailable because x509 doesn't support ML-DSA before Go 1.27.
func MLDSAMethod(*x509.Certificate, crypto.Signer) jwt.SigningMethod { return nil }

// IsMLDSAPublicKey reports false when native ML-DSA is unavailable.
func IsMLDSAPublicKey(crypto.PublicKey) bool { return false }
