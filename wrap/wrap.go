// Package wrap seals small secrets at rest with AES-256-GCM and a random 96-bit
// nonce: x_i under k_S, k_eph under k_M, staging records under k_eph. The AAD
// binds each value to where it is stored, so a copied row fails to open.
package wrap

import "errors"

// KeySize is the AES-256 key size.
const KeySize = 32

// ErrNotImplemented is returned by scaffolding that is not written yet.
var ErrNotImplemented = errors.New("wrap: not implemented")

// Seal returns nonce || ciphertext || tag.
func Seal(key, plaintext, aad []byte) ([]byte, error) {
	return nil, ErrNotImplemented
}

// Open reverses Seal.
func Open(key, sealed, aad []byte) ([]byte, error) {
	return nil, ErrNotImplemented
}
