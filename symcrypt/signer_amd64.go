// Copyright (c) Microsoft Corporation.
// Licensed under the MIT license.

//go:build cgo && go1.27 && (windows || linux)

// Package symcrypt provides an explicitly constructed x64 SymCrypt signer for
// Windows and Linux. Importing it loads no native module.
package symcrypt

// #include "bridge.h"
import "C"

import (
	"crypto"
	"crypto/mldsa"
	"crypto/sha256"
	"errors"
	"fmt"
	"io"
	"os"
	"runtime"
	"sync"
	"syscall"
	"unsafe"
)

// Signer owns one native key. Copies share its lifetime. Call Close when done.
type Signer struct {
	state *keyState
	pub   *mldsa.PublicKey
}

type keyState struct {
	mu   sync.Mutex
	k    *C.sc_key
	file *os.File
}

var _ crypto.Signer = (*Signer)(nil)

// Generate creates a new ephemeral key inside the pinned module at path.
func Generate(path string, params mldsa.Parameters) (*Signer, error) {
	return open(path, params, nil)
}

// NewFromSeed imports an application-owned 32-byte seed. It does not retain
// the slice; the caller owns its erasure. Never extract a seed from an HSM.
func NewFromSeed(path string, params mldsa.Parameters, seed []byte) (*Signer, error) {
	if len(seed) != mldsa.PrivateKeySize {
		return nil, errors.New("symcrypt: expected a 32-byte ML-DSA seed")
	}
	return open(path, params, seed)
}

func open(path string, params mldsa.Parameters, seed []byte) (*Signer, error) {
	var set C.int
	switch params {
	case mldsa.MLDSA44():
		set = 44
	case mldsa.MLDSA65():
		set = 65
	case mldsa.MLDSA87():
		set = 87
	default:
		return nil, errors.New("symcrypt: unsupported ML-DSA parameters")
	}
	f, p, err := moduleImage(path)
	if err != nil {
		return nil, err
	}
	hash := sha256.New()
	if _, err := io.Copy(hash, f); err != nil {
		f.Close()
		return nil, err
	}
	if fmt.Sprintf("%x", hash.Sum(nil)) != librarySHA256 {
		f.Close()
		return nil, errors.New("symcrypt: native module SHA-256 mismatch")
	}
	pub := make([]byte, params.PublicKeySize())
	var k *C.sc_key
	status := C.sc_open(p, set, bytePointer(seed), bytePointer(pub), C.size_t(len(pub)), &k)
	if status != 0 {
		f.Close()
		return nil, nativeError("open key", status)
	}
	key, err := mldsa.NewPublicKey(params, pub)
	if err != nil {
		C.sc_close(k)
		f.Close()
		return nil, err
	}
	state := &keyState{k: k, file: f}
	runtime.SetFinalizer(state, (*keyState).close)
	return &Signer{state, key}, nil
}

func bytePointer(b []byte) *C.uchar { return (*C.uchar)(unsafe.Pointer(unsafe.SliceData(b))) }

func nativeError(op string, status C.int) error {
	if status < 0 {
		return fmt.Errorf("symcrypt: %s: %w", op, syscall.Errno(-status))
	}
	return fmt.Errorf("symcrypt: %s: SymCrypt status %#x", op, uint32(status))
}

// Public returns the native Go public key; it remains valid after Close.
func (s *Signer) Public() crypto.PublicKey {
	if s == nil || s.pub == nil {
		return nil
	}
	return s.pub
}

// Sign signs the unmodified message with empty context, using SymCrypt's RNG.
// The supplied random reader is not used. No prehash or fallback is supported.
func (s *Signer) Sign(_ io.Reader, message []byte, opts crypto.SignerOpts) ([]byte, error) {
	switch o := opts.(type) {
	case crypto.Hash:
		if o != 0 {
			return nil, errors.New("symcrypt: prehash not supported")
		}
	case *mldsa.Options:
		if o == nil || o.Context != "" {
			return nil, errors.New("symcrypt: expected empty context")
		}
	default:
		return nil, errors.New("symcrypt: expected pure ML-DSA signer options")
	}
	if s == nil || s.state == nil {
		return nil, errors.New("symcrypt: uninitialized signer")
	}
	s.state.mu.Lock()
	defer s.state.mu.Unlock()
	if s.state.k == nil {
		return nil, errors.New("symcrypt: signer closed")
	}
	sig := make([]byte, s.pub.Parameters().SignatureSize())
	if status := C.sc_sign(s.state.k, bytePointer(message), C.size_t(len(message)), bytePointer(sig), C.size_t(len(sig))); status != 0 {
		return nil, nativeError("sign", status)
	}
	return sig, nil
}

// Close releases the native key and module reference. It waits for active signing
// calls and can be called more than once.
func (s *Signer) Close() {
	if s != nil && s.state != nil {
		s.state.close()
	}
}

func (s *keyState) close() {
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.k != nil {
		C.sc_close(s.k)
		s.k = nil
		s.file.Close()
	}
}
