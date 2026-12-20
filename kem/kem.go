// Package kem encrypts one feedback item to the Evaluator (D3, D10, D26):
//
//	(ss, c0)       = ML-KEM-768.Encapsulate(ek)
//	k_msg || nonce = HKDF-SHA3-256(ikm = ss, no salt, no info), 44 bytes
//	ct             = AES-256-GCM(k_msg, nonce, plaintext, aad)
//
// The key depends on ss alone: ML-KEM already ties ss to c0 and to ek, and the
// caller binds its context (the envelope header) through aad. Each k_msg
// protects exactly one message, so the nonce can come from HKDF.
package kem

import (
	"crypto/mlkem"
	"errors"
)

const (
	// EncapsulationKeySize is the size of pk_E.
	EncapsulationKeySize = mlkem.EncapsulationKeySize768
	// CiphertextSize is the size of c0.
	CiphertextSize = mlkem.CiphertextSize768
	// SeedSize is the size of the stored sk_E seed.
	SeedSize = mlkem.SeedSize
	// TagSize is the AES-GCM tag size.
	TagSize   = 16
	keySize   = 32
	nonceSize = 12
)

// ErrNotImplemented is returned by scaffolding that is not written yet.
var ErrNotImplemented = errors.New("kem: not implemented")

// Seal encrypts plaintext to the encapsulation key ek. aad is authenticated
// but not encrypted; anon-fb passes the 51-byte envelope header.
func Seal(ek, plaintext, aad []byte) (c0, ct []byte, err error) {
	return nil, nil, ErrNotImplemented
}

// Open decrypts with the decapsulation key held as its 64-byte seed.
func Open(seed, c0, ct, aad []byte) ([]byte, error) {
	return nil, ErrNotImplemented
}
