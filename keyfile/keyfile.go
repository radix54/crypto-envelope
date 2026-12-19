// Package keyfile stores the Evaluator's sk_E seed in a file the Evaluator
// downloads (D7): K = Argon2id(passphrase, salt), body = AES-256-GCM(K, seed),
// with the file header as AAD. Argon2id comes from golang.org/x/crypto/argon2,
// added when this package is written.
package keyfile

import "errors"

// Params are the Argon2id cost parameters.
type Params struct {
	MemoryKiB uint32
	Time      uint32
	Threads   uint8
}

// DefaultParams follows D16: m = 64 MiB, t = 3, p = 1.
var DefaultParams = Params{MemoryKiB: 64 * 1024, Time: 3, Threads: 1}

// SaltSize is the Argon2id salt size.
const SaltSize = 16

// ErrNotImplemented is returned by scaffolding that is not written yet.
var ErrNotImplemented = errors.New("keyfile: not implemented")

// Seal encrypts seed under passphrase and returns the file contents.
func Seal(passphrase, seed, header []byte, p Params) ([]byte, error) {
	return nil, ErrNotImplemented
}

// Open decrypts a key file and returns the seed.
func Open(passphrase, file []byte) ([]byte, error) {
	return nil, ErrNotImplemented
}
