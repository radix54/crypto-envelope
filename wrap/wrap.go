// Package wrap seals small secrets at rest with AES-256-GCM and a random 96-bit
// nonce: x_i under k_S, k_eph under k_M, staging records under k_eph. The AAD
// binds each value to where it is stored, so a copied row fails to open.
//
// A sealed value is nonce || ciphertext || tag. A table that keeps the nonce in
// a column of its own stores sealed[:NonceSize] there and the rest beside it,
// and joins them again before Open.
//
// With random 96-bit nonces one key may seal at most 2^32 values. Every key in
// anon-fb seals far fewer: one value per participant, round or submission.
package wrap

import (
	"bytes"
	"crypto/aes"
	"crypto/cipher"
	"crypto/rand"
	"errors"
)

const (
	// KeySize is the AES-256 key size.
	KeySize = 32
	// NonceSize is the size of the random nonce at the start of a sealed value.
	NonceSize = 12
	// TagSize is the size of the GCM tag at the end of a sealed value.
	TagSize = 16
	// Overhead is the number of bytes Seal adds to the plaintext.
	Overhead = NonceSize + TagSize
)

var (
	// ErrKeySize means the key is not exactly KeySize bytes.
	ErrKeySize = errors.New("wrap: key must be 32 bytes")
	// ErrOpen means the sealed value is too short or does not authenticate
	// under the key and AAD. It does not say which.
	ErrOpen = errors.New("wrap: cannot open sealed value")
)

// Seal encrypts plaintext under key with AES-256-GCM and a fresh nonce from
// crypto/rand, and returns nonce || ciphertext || tag. aad is authenticated
// but not part of the result: Open needs the same aad.
func Seal(key, plaintext, aad []byte) ([]byte, error) {
	nonce := make([]byte, NonceSize)
	if _, err := rand.Read(nonce); err != nil {
		return nil, err
	}
	return sealWithNonce(key, nonce, plaintext, aad)
}

// Open checks and decrypts a value made by Seal under the same key and aad.
// It returns ErrKeySize for a key of the wrong size and ErrOpen for anything
// else that fails.
func Open(key, sealed, aad []byte) ([]byte, error) {
	aead, err := newGCM(key)
	if err != nil {
		return nil, err
	}
	if len(sealed) < Overhead {
		return nil, ErrOpen
	}
	plaintext, err := aead.Open(nil, sealed[:NonceSize], sealed[NonceSize:], aad)
	if err != nil {
		return nil, ErrOpen
	}
	return plaintext, nil
}

// sealWithNonce is Seal with the nonce given by the caller. Only Seal and the
// known-answer test call it: a nonce must never seal twice under one key.
func sealWithNonce(key, nonce, plaintext, aad []byte) ([]byte, error) {
	aead, err := newGCM(key)
	if err != nil {
		return nil, err
	}
	return aead.Seal(bytes.Clone(nonce), nonce, plaintext, aad), nil
}

// newGCM returns AES-GCM under key. It refuses every key but a 32-byte one:
// aes.NewCipher alone would also accept AES-128 and AES-192 keys.
func newGCM(key []byte) (cipher.AEAD, error) {
	if len(key) != KeySize {
		return nil, ErrKeySize
	}
	block, err := aes.NewCipher(key)
	if err != nil {
		return nil, err
	}
	return cipher.NewGCM(block)
}
