// Package keyfile reads and writes the Evaluator's key file (D7): the 64-byte
// ML-KEM-1024 seed d || z, exactly as crypto/mlkem exports it. There is no
// header and no passphrase. Whoever holds the file can decrypt the round, so
// its only protection is the Evaluator's own storage (assumption A3).
//
// The file names no round. The caller matches it to a round by comparing the
// fingerprint of dk.EncapsulationKey() with the round's (anon-fb D25).
package keyfile

import (
	"crypto/mlkem"
	"errors"
)

// Size is the exact size of a key file.
const Size = mlkem.SeedSize

// ErrSize is returned for a file that is not exactly Size bytes.
var ErrSize = errors.New("keyfile: wrong size")

// Encode returns the key file contents for dk.
func Encode(dk *mlkem.DecapsulationKey1024) []byte {
	return dk.Bytes()
}

// Decode parses a key file. It accepts exactly Size bytes and nothing else:
// no trailing newline, no encoding, so a damaged or wrong file fails here
// instead of producing a wrong key.
func Decode(file []byte) (*mlkem.DecapsulationKey1024, error) {
	if len(file) != Size {
		return nil, ErrSize
	}
	return mlkem.NewDecapsulationKey1024(file)
}
