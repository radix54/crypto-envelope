// Package kem encrypts one feedback item to the Evaluator (D3, D10):
//
//	(ss, c0)      = ML-KEM-768.Encapsulate(ek)
//	k_msg || nonce = HKDF-SHA3-256(ikm = ss, salt, info || H(ek) || c0), 44 bytes
//	ct            = AES-256-GCM(k_msg, nonce, plaintext, aad)
//
// Each k_msg protects exactly one message, so the nonce can come from HKDF.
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

// Params are the context bindings of one item. Salt is the round id, Info the
// domain tag, AAD the envelope header.
type Params struct {
	Salt []byte
	Info []byte
	AAD  []byte
}

// Seal encrypts plaintext to the encapsulation key ek.
func Seal(ek, plaintext []byte, p Params) (c0, ct []byte, err error) {
	return nil, nil, ErrNotImplemented
}

// Open decrypts with the decapsulation key held as its 64-byte seed.
func Open(seed, c0, ct []byte, p Params) ([]byte, error) {
	return nil, ErrNotImplemented
}
