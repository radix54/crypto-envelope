package kem_test

import (
	"bytes"
	"crypto/aes"
	"crypto/cipher"
	"crypto/hkdf"
	"crypto/mlkem"
	"crypto/sha3"
	"testing"

	"github.com/radix54/crypto-envelope/kem"
	"github.com/radix54/crypto-envelope/pad"
)

func TestSealOpenPaddedFeedback(t *testing.T) {
	dk := newKey(t)
	ek := dk.EncapsulationKey().Bytes()
	feedback := []byte("anonymous feedback")
	padded, err := pad.Pad(feedback)
	if err != nil {
		t.Fatal(err)
	}
	p := kem.Params{
		Salt: []byte("round A"),
		Info: []byte("feedback"),
		AAD:  []byte("envelope header"),
	}
	c0, ct, err := kem.Seal(ek, padded, p)
	if err != nil {
		t.Fatal(err)
	}
	if len(c0) != kem.CiphertextSize || len(ct) != pad.Size+kem.TagSize {
		t.Fatalf("unexpected lengths: c0 = %d, ct = %d", len(c0), len(ct))
	}
	got, err := kem.Open(dk.Bytes(), c0, ct, p)
	if err != nil {
		t.Fatal(err)
	}
	message, err := pad.Unpad(got)
	if err != nil || !bytes.Equal(message, feedback) {
		t.Fatalf("unpadded message = %x, %v", message, err)
	}
}

func TestSealMatchesSpecifiedDerivation(t *testing.T) {
	dk := newKey(t)
	ek := dk.EncapsulationKey().Bytes()
	p := kem.Params{Salt: []byte{0, 1}, Info: []byte{0x80, 0}, AAD: []byte{2, 0}}
	message := []byte{0, 3}
	c0, ct, err := kem.Seal(ek, message, p)
	if err != nil {
		t.Fatal(err)
	}
	ss, err := dk.Decapsulate(c0)
	if err != nil {
		t.Fatal(err)
	}
	keyHash := sha3.Sum256(ek)
	info := string(p.Info) + string(keyHash[:]) + string(c0)
	material, err := hkdf.Key(sha3.New256, ss, p.Salt, info, 44)
	if err != nil {
		t.Fatal(err)
	}
	block, err := aes.NewCipher(material[:32])
	if err != nil {
		t.Fatal(err)
	}
	gcm, err := cipher.NewGCM(block)
	if err != nil {
		t.Fatal(err)
	}
	got, err := gcm.Open(nil, material[32:], ct, p.AAD)
	if err != nil || !bytes.Equal(got, message) {
		t.Fatalf("standard AES-GCM open = %x, %v", got, err)
	}
}

func TestOpenRejectsInvalidInput(t *testing.T) {
	dk := newKey(t)
	seed := dk.Bytes()
	p := kem.Params{Salt: []byte("round A"), Info: []byte("feedback"), AAD: []byte("header")}
	c0, ct, err := kem.Seal(dk.EncapsulationKey().Bytes(), []byte("feedback"), p)
	if err != nil {
		t.Fatal(err)
	}
	changedC0 := bytes.Clone(c0)
	changedC0[0] ^= 1
	changedCT := bytes.Clone(ct)
	changedCT[len(changedCT)-1] ^= 1
	for _, tc := range []struct {
		name         string
		seed, c0, ct []byte
		p            kem.Params
	}{
		{"wrong recipient", newKey(t).Bytes(), c0, ct, p},
		{"short seed", seed[:kem.SeedSize-1], c0, ct, p},
		{"short encapsulation", seed, c0[:kem.CiphertextSize-1], ct, p},
		{"short ciphertext", seed, c0, ct[:kem.TagSize-1], p},
		{"modified encapsulation", seed, changedC0, ct, p},
		{"modified tag", seed, c0, changedCT, p},
		{"wrong salt", seed, c0, ct, kem.Params{Salt: []byte("round B"), Info: p.Info, AAD: p.AAD}},
		{"wrong info", seed, c0, ct, kem.Params{Salt: p.Salt, Info: []byte("other"), AAD: p.AAD}},
		{"wrong AAD", seed, c0, ct, kem.Params{Salt: p.Salt, Info: p.Info, AAD: []byte("other")}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			got, err := kem.Open(tc.seed, tc.c0, tc.ct, tc.p)
			if err == nil || got != nil {
				t.Fatalf("expected rejection, got %x, %v", got, err)
			}
		})
	}
}

func TestSealRejectsInvalidPublicKeys(t *testing.T) {
	for _, ek := range [][]byte{nil, bytes.Repeat([]byte{0xff}, kem.EncapsulationKeySize)} {
		if c0, ct, err := kem.Seal(ek, nil, kem.Params{}); err == nil || c0 != nil || ct != nil {
			t.Fatalf("accepted invalid public key of length %d", len(ek))
		}
	}
}

func newKey(t *testing.T) *mlkem.DecapsulationKey768 {
	t.Helper()
	dk, err := mlkem.GenerateKey768()
	if err != nil {
		t.Fatal(err)
	}
	return dk
}
