// Package keyfile protects the Evaluator's ML-KEM-768 seed with Argon2id 1.3 and
// AES-256-GCM. The v1 format uses big-endian integers and the following fields:
//
//	"AFKF" (4) | version (1) | threads (1) | memory in KiB (4) | iterations (4) |
//	header length (2) | salt (16) | caller header (variable) |
//	nonce (12) | encrypted seed (64) | tag (16)
//
// The version byte is 1. The caller header is optional, public, and may be up
// to 65535 bytes. AES-GCM authenticates all bytes preceding the nonce as AAD.
package keyfile

import (
	"crypto/mlkem"
	"crypto/rand"
	"encoding/binary"
	"errors"
	"fmt"
	"math"

	"github.com/radix54/crypto-envelope/wrap"
	"golang.org/x/crypto/argon2"
)

// Params are the Argon2id costs. Format v1 accepts 64–128 MiB of memory,
// 3–4 iterations, and 1–4 threads.
type Params struct {
	MemoryKiB uint32
	Time      uint32
	Threads   uint8
}

const (
	magic          = "AFKF"
	version        = 1
	minMemoryKiB   = 64 * 1024
	maxMemoryKiB   = 128 * 1024
	minTime        = 3
	maxTime        = 4
	maxThreads     = 4
	saltOffset     = 16
	fixedHeaderLen = saltOffset + SaltSize
	sealedSeedLen  = 12 + mlkem.SeedSize + 16
)

// DefaultParams follows D16: m = 64 MiB, t = 3, p = 1.
var DefaultParams = Params{MemoryKiB: minMemoryKiB, Time: minTime, Threads: 1}

// SaltSize is the Argon2id salt size.
const SaltSize = 16

// Seal encrypts a 64-byte ML-KEM seed with a nonempty passphrase. The optional
// caller header is stored in cleartext and authenticated with the seed.
func Seal(passphrase, seed, header []byte, p Params) ([]byte, error) {
	if len(passphrase) == 0 {
		return nil, errors.New("keyfile: empty passphrase")
	}
	if len(seed) != mlkem.SeedSize {
		return nil, errors.New("keyfile: invalid ML-KEM seed length")
	}
	if len(header) > math.MaxUint16 {
		return nil, errors.New("keyfile: caller header too long")
	}
	if err := p.validate(); err != nil {
		return nil, err
	}

	headerEnd := fixedHeaderLen + len(header)
	file := make([]byte, headerEnd, headerEnd+sealedSeedLen)
	copy(file[:4], magic)
	file[4] = version
	file[5] = p.Threads
	binary.BigEndian.PutUint32(file[6:10], p.MemoryKiB)
	binary.BigEndian.PutUint32(file[10:14], p.Time)
	binary.BigEndian.PutUint16(file[14:16], uint16(len(header))) // length checked above
	salt := file[saltOffset:fixedHeaderLen]
	_, _ = rand.Read(salt) // Read fills the salt or terminates the process.
	copy(file[fixedHeaderLen:], header)

	key := deriveKey(passphrase, salt, p)
	defer clear(key)
	body, err := wrap.Seal(key, seed, file)
	if err != nil {
		return nil, fmt.Errorf("keyfile: seal seed: %w", err)
	}
	return append(file, body...), nil
}

// Open decrypts a key file and returns the seed.
func Open(passphrase, file []byte) ([]byte, error) {
	if len(passphrase) == 0 {
		return nil, errors.New("keyfile: empty passphrase")
	}
	if len(file) < fixedHeaderLen+sealedSeedLen || string(file[:4]) != magic {
		return nil, errors.New("keyfile: invalid file header")
	}
	if file[4] != version {
		return nil, fmt.Errorf("keyfile: unsupported format version %d", file[4])
	}
	headerEnd := fixedHeaderLen + int(binary.BigEndian.Uint16(file[14:16]))
	if len(file) != headerEnd+sealedSeedLen {
		return nil, errors.New("keyfile: invalid file length")
	}
	p := Params{
		MemoryKiB: binary.BigEndian.Uint32(file[6:10]),
		Time:      binary.BigEndian.Uint32(file[10:14]),
		Threads:   file[5],
	}
	if err := p.validate(); err != nil {
		return nil, err
	}

	key := deriveKey(passphrase, file[saltOffset:fixedHeaderLen], p)
	defer clear(key)
	seed, err := wrap.Open(key, file[headerEnd:], file[:headerEnd])
	if err != nil {
		return nil, fmt.Errorf("keyfile: open seed: %w", err)
	}
	return seed, nil
}

func (p Params) validate() error {
	if p.MemoryKiB < minMemoryKiB || p.MemoryKiB > maxMemoryKiB ||
		p.Time < minTime || p.Time > maxTime ||
		p.Threads < 1 || p.Threads > maxThreads {
		return errors.New("keyfile: Argon2id parameters out of range")
	}
	return nil
}

func deriveKey(passphrase, salt []byte, p Params) []byte {
	return argon2.IDKey(passphrase, salt, p.Time, p.MemoryKiB, p.Threads, wrap.KeySize)
}
