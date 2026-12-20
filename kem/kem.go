// Package kem encrypts one feedback item to the Evaluator (D3, D10, D26):
//
//	(ss, c0)       = ML-KEM-1024.Encapsulate(ek)
//	k_msg || nonce = HKDF-SHA3-256(ikm = ss, no salt, no info), 44 bytes
//	ct             = AES-256-GCM(k_msg, nonce, plaintext, aad)
//
// The key depends on ss alone: ML-KEM already ties ss to c0 and to ek, and the
// caller binds its context (the envelope header) through aad. Each k_msg
// protects exactly one message, so the nonce can come from HKDF.
//
// ss and k_msg are erased after use. The AES key schedule and the decapsulation
// key rebuilt from the seed cannot be: the standard library offers no way to
// clear them.
package kem

import (
	"crypto/aes"
	"crypto/cipher"
	"crypto/hkdf"
	"crypto/mlkem"
	"crypto/sha3"
	"errors"
)

const (
	// EncapsulationKeySize is the size of pk_E.
	EncapsulationKeySize = mlkem.EncapsulationKeySize1024
	// CiphertextSize is the size of c0.
	CiphertextSize = mlkem.CiphertextSize1024
	// SeedSize is the size of the stored sk_E seed.
	SeedSize = mlkem.SeedSize
	// TagSize is the AES-GCM tag size.
	TagSize   = 16
	keySize   = 32
	nonceSize = 12
)

var (
	// ErrKey means ek is not a valid ML-KEM-1024 encapsulation key.
	ErrKey = errors.New("kem: invalid encapsulation key")
	// ErrSize means the seed or c0 has the wrong size, or ct is shorter than
	// a tag.
	ErrSize = errors.New("kem: wrong input size")
	// ErrOpen means ct does not authenticate under the key from c0 and aad.
	ErrOpen = errors.New("kem: cannot open ciphertext")
)

// Seal encrypts plaintext to the encapsulation key ek. aad is authenticated
// but not encrypted; anon-fb passes the 51-byte envelope header. It returns
// the ML-KEM ciphertext c0 and ct, which is TagSize bytes longer than the
// plaintext.
func Seal(ek, plaintext, aad []byte) (c0, ct []byte, err error) {
	key, err := mlkem.NewEncapsulationKey1024(ek)
	if err != nil {
		return nil, nil, ErrKey
	}
	ss, c0 := key.Encapsulate()
	ct, err = sealWithSharedKey(ss, plaintext, aad)
	if err != nil {
		return nil, nil, err
	}
	return c0, ct, nil
}

// Open decrypts with the decapsulation key held as its 64-byte seed. It
// returns ErrSize if the seed or c0 has the wrong size or ct is shorter than
// a tag, and ErrOpen if ct does not authenticate. A changed c0 still
// decapsulates, because ML-KEM rejects implicitly, but to a key under which
// ct fails.
func Open(seed, c0, ct, aad []byte) ([]byte, error) {
	if len(seed) != SeedSize || len(c0) != CiphertextSize || len(ct) < TagSize {
		return nil, ErrSize
	}
	dk, err := mlkem.NewDecapsulationKey1024(seed)
	if err != nil {
		return nil, ErrSize
	}
	ss, err := dk.Decapsulate(c0)
	if err != nil {
		return nil, ErrSize
	}
	aead, nonce, err := newAEAD(ss)
	if err != nil {
		return nil, err
	}
	plaintext, err := aead.Open(nil, nonce, ct, aad)
	if err != nil {
		return nil, ErrOpen
	}
	return plaintext, nil
}

// sealWithSharedKey is the part of Seal after encapsulation. Seal passes the
// ss of a fresh encapsulation; the known-answer test passes a fixed one.
func sealWithSharedKey(ss, plaintext, aad []byte) ([]byte, error) {
	aead, nonce, err := newAEAD(ss)
	if err != nil {
		return nil, err
	}
	return aead.Seal(nil, nonce, plaintext, aad), nil
}

// newAEAD derives k_msg || nonce from ss, and returns AES-256-GCM under k_msg
// together with the nonce. It erases ss and k_msg before returning.
func newAEAD(ss []byte) (cipher.AEAD, []byte, error) {
	defer clear(ss)
	okm, err := deriveKey(ss)
	if err != nil {
		return nil, nil, err
	}
	kMsg, nonce := okm[:keySize], okm[keySize:]
	defer clear(kMsg)
	block, err := aes.NewCipher(kMsg)
	if err != nil {
		return nil, nil, err
	}
	aead, err := cipher.NewGCM(block)
	if err != nil {
		return nil, nil, err
	}
	return aead, nonce, nil
}

// deriveKey returns k_msg || nonce = HKDF-SHA3-256(ikm = ss, no salt, no
// info), 44 bytes (D26).
func deriveKey(ss []byte) ([]byte, error) {
	return hkdf.Key(sha3.New256, ss, nil, "", keySize+nonceSize)
}
