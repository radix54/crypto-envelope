// Package wrap seals small secrets at rest with AES-256-GCM and a random 96-bit
// nonce: x_i under k_S, k_eph under k_M, staging records under k_eph. The AAD
// binds each value to where it is stored, so a copied row fails to open.
package wrap

import (
	"crypto/aes"
	"crypto/cipher"
	"fmt"
)

// KeySize is the AES-256 key size.
const KeySize = 32

// Seal returns nonce || ciphertext || tag. A key may seal at most 2^32 messages.
func Seal(key, plaintext, aad []byte) ([]byte, error) {
	gcm, err := newGCM(key)
	if err != nil {
		return nil, err
	}
	return gcm.Seal(nil, nil, plaintext, aad), nil
}

// Open reverses Seal.
func Open(key, sealed, aad []byte) ([]byte, error) {
	gcm, err := newGCM(key)
	if err != nil {
		return nil, err
	}
	return gcm.Open(nil, nil, sealed, aad)
}

func newGCM(key []byte) (cipher.AEAD, error) {
	if len(key) != KeySize {
		return nil, fmt.Errorf("wrap: expected a %d-byte key", KeySize)
	}
	block, err := aes.NewCipher(key)
	if err != nil {
		return nil, err
	}
	return cipher.NewGCMWithRandomNonce(block)
}
