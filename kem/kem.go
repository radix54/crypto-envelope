// Package kem encrypts one feedback item to the Evaluator (D3, D10):
//
//	(ss, c0)      = ML-KEM-768.Encapsulate(ek)
//	k_msg || nonce = HKDF-SHA3-256(ikm = ss, salt, info || SHA3-256(ek) || c0), 44 bytes
//	ct            = AES-256-GCM(k_msg, nonce, plaintext, aad)
//
// Each k_msg protects exactly one message, so the nonce can come from HKDF.
package kem

import (
	"crypto/aes"
	"crypto/cipher"
	"crypto/hkdf"
	"crypto/mlkem"
	"crypto/sha3"
	"errors"
	"fmt"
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

// Params are the context bindings of one item. Salt is the round id, Info the
// domain tag, and AAD the envelope header. Seal and Open must use the same bytes.
type Params struct {
	Salt []byte
	Info []byte
	AAD  []byte
}

// Seal encrypts plaintext to the serialized ML-KEM-768 encapsulation key ek.
// It returns the ML-KEM ciphertext c0 and the AES-GCM ciphertext with its tag.
func Seal(ek, plaintext []byte, p Params) (c0, ct []byte, err error) {
	publicKey, err := mlkem.NewEncapsulationKey768(ek)
	if err != nil {
		return nil, nil, fmt.Errorf("kem: parse public key: %w", err)
	}

	ss, c0 := publicKey.Encapsulate()
	defer clear(ss)
	gcm, nonce, err := newMessageCipher(ss, ek, c0, p)
	if err != nil {
		return nil, nil, err
	}
	return c0, gcm.Seal(nil, nonce[:], plaintext, p.AAD), nil
}

// Open decrypts with the decapsulation key held as its 64-byte seed.
func Open(seed, c0, ct []byte, p Params) ([]byte, error) {
	if len(c0) != CiphertextSize {
		return nil, errors.New("kem: invalid ML-KEM ciphertext length")
	}
	if len(ct) < TagSize {
		return nil, errors.New("kem: invalid AES-GCM ciphertext length")
	}
	privateKey, err := mlkem.NewDecapsulationKey768(seed)
	if err != nil {
		return nil, fmt.Errorf("kem: parse private key seed: %w", err)
	}

	ss, err := privateKey.Decapsulate(c0)
	if err != nil {
		return nil, fmt.Errorf("kem: decapsulate: %w", err)
	}
	defer clear(ss)
	gcm, nonce, err := newMessageCipher(ss, privateKey.EncapsulationKey().Bytes(), c0, p)
	if err != nil {
		return nil, err
	}
	plaintext, err := gcm.Open(nil, nonce[:], ct, p.AAD)
	if err != nil {
		return nil, fmt.Errorf("kem: open ciphertext: %w", err)
	}
	return plaintext, nil
}

func newMessageCipher(ss, ek, c0 []byte, p Params) (cipher.AEAD, [nonceSize]byte, error) {
	var nonce [nonceSize]byte
	keyHash := sha3.Sum256(ek)
	info := make([]byte, 0, len(p.Info)+len(keyHash)+len(c0))
	info = append(info, p.Info...)
	info = append(info, keyHash[:]...)
	info = append(info, c0...)
	material, err := hkdf.Key(sha3.New256, ss, p.Salt, string(info), keySize+nonceSize)
	if err != nil {
		return nil, nonce, fmt.Errorf("kem: derive message key: %w", err)
	}
	defer clear(material)

	block, err := aes.NewCipher(material[:keySize])
	if err != nil {
		return nil, nonce, fmt.Errorf("kem: initialize AES: %w", err)
	}
	gcm, err := cipher.NewGCM(block)
	if err != nil {
		return nil, nonce, fmt.Errorf("kem: initialize GCM: %w", err)
	}
	copy(nonce[:], material[keySize:])
	return gcm, nonce, nil
}
