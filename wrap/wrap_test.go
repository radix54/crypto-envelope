package wrap_test

import (
	"bytes"
	"crypto/aes"
	"crypto/cipher"
	"testing"

	"github.com/radix54/crypto-envelope/wrap"
)

func TestSealWireFormat(t *testing.T) {
	key := bytes.Repeat([]byte{1}, wrap.KeySize)
	aad := []byte("record identifier")
	block, err := aes.NewCipher(key)
	if err != nil {
		t.Fatal(err)
	}
	gcm, err := cipher.NewGCM(block)
	if err != nil {
		t.Fatal(err)
	}
	for _, plaintext := range [][]byte{nil, {0, 1, 2}} {
		sealed, err := wrap.Seal(key, plaintext, aad)
		if err != nil {
			t.Fatal(err)
		}
		if len(sealed) != len(plaintext)+28 {
			t.Fatalf("sealed length = %d, want %d", len(sealed), len(plaintext)+28)
		}
		got, err := gcm.Open(nil, sealed[:12], sealed[12:], aad)
		if err != nil || !bytes.Equal(got, plaintext) {
			t.Fatalf("standard AES-GCM open = %x, %v", got, err)
		}
		got, err = wrap.Open(key, sealed, aad)
		if err != nil || !bytes.Equal(got, plaintext) {
			t.Fatalf("wrap.Open = %x, %v", got, err)
		}
	}
}

func TestOpenRejectsInvalidInput(t *testing.T) {
	key := bytes.Repeat([]byte{1}, wrap.KeySize)
	aad := []byte("round A")
	sealed, err := wrap.Seal(key, []byte("secret"), aad)
	if err != nil {
		t.Fatal(err)
	}
	for _, tc := range []struct {
		name        string
		key, sealed []byte
		aad         []byte
	}{
		{"wrong key", make([]byte, wrap.KeySize), sealed, aad},
		{"wrong AAD", key, sealed, []byte("round B")},
		{"truncated", key, sealed[:27], aad},
	} {
		t.Run(tc.name, func(t *testing.T) {
			if got, err := wrap.Open(tc.key, tc.sealed, tc.aad); err == nil || got != nil {
				t.Fatalf("expected rejection, got %x, %v", got, err)
			}
		})
	}
	for _, offset := range []int{0, 12, len(sealed) - 1} {
		tampered := bytes.Clone(sealed)
		tampered[offset] ^= 1
		if got, err := wrap.Open(key, tampered, aad); err == nil || got != nil {
			t.Fatalf("tamper at %d: got %x, %v", offset, got, err)
		}
	}
	for _, size := range []int{16, 24, 31, 33} {
		invalidKey := make([]byte, size)
		if _, err := wrap.Seal(invalidKey, nil, aad); err == nil {
			t.Errorf("Seal accepted a %d-byte key", size)
		}
		if _, err := wrap.Open(invalidKey, sealed, aad); err == nil {
			t.Errorf("Open accepted a %d-byte key", size)
		}
	}
}
