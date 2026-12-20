package keyfile_test

import (
	"bytes"
	"crypto/aes"
	"crypto/cipher"
	"crypto/mlkem"
	"encoding/binary"
	"testing"

	"github.com/radix54/crypto-envelope/keyfile"
	"golang.org/x/crypto/argon2"
)

func TestKeyFileV1(t *testing.T) {
	passphrase := []byte("test passphrase")
	seed := bytes.Repeat([]byte{9}, mlkem.SeedSize)
	header := []byte{0, 'r', 0xff}
	p := keyfile.DefaultParams
	p.Threads = 2
	file, err := keyfile.Seal(passphrase, seed, header, p)
	if err != nil {
		t.Fatal(err)
	}

	headerEnd := 32 + len(header)
	if len(file) != headerEnd+12+mlkem.SeedSize+16 {
		t.Fatalf("file length = %d", len(file))
	}
	if string(file[:4]) != "AFKF" || file[4] != 1 || file[5] != p.Threads ||
		binary.BigEndian.Uint32(file[6:10]) != p.MemoryKiB ||
		binary.BigEndian.Uint32(file[10:14]) != p.Time ||
		int(binary.BigEndian.Uint16(file[14:16])) != len(header) ||
		!bytes.Equal(file[32:headerEnd], header) {
		t.Fatalf("unexpected v1 header: %x", file[:headerEnd])
	}
	key := argon2.IDKey(passphrase, file[16:32], p.Time, p.MemoryKiB, p.Threads, 32)
	block, err := aes.NewCipher(key)
	if err != nil {
		t.Fatal(err)
	}
	gcm, err := cipher.NewGCM(block)
	if err != nil {
		t.Fatal(err)
	}
	body := file[headerEnd:]
	got, err := gcm.Open(nil, body[:12], body[12:], file[:headerEnd])
	if err != nil || !bytes.Equal(got, seed) {
		t.Fatalf("standard AES-GCM open = %x, %v", got, err)
	}
	got, err = keyfile.Open(passphrase, file)
	if err != nil || !bytes.Equal(got, seed) {
		t.Fatalf("keyfile.Open = %x, %v", got, err)
	}

	t.Run("wrong passphrase", func(t *testing.T) {
		if got, err := keyfile.Open([]byte("other passphrase"), file); err == nil || got != nil {
			t.Fatalf("expected rejection, got %x, %v", got, err)
		}
	})
	for _, tc := range []struct {
		name   string
		offset int
	}{
		{"caller header", 32},
		{"authentication tag", len(file) - 1},
	} {
		t.Run(tc.name, func(t *testing.T) {
			tampered := bytes.Clone(file)
			tampered[tc.offset] ^= 1
			if got, err := keyfile.Open(passphrase, tampered); err == nil || got != nil {
				t.Fatalf("expected rejection, got %x, %v", got, err)
			}
		})
	}
}

func TestOpenRejectsInvalidFiles(t *testing.T) {
	passphrase := []byte("test passphrase")
	seed := bytes.Repeat([]byte{9}, mlkem.SeedSize)
	file, err := keyfile.Seal(passphrase, seed, nil, keyfile.DefaultParams)
	if err != nil {
		t.Fatal(err)
	}
	got, err := keyfile.Open(passphrase, file)
	if err != nil || !bytes.Equal(got, seed) {
		t.Fatalf("Open with an empty caller header = %x, %v", got, err)
	}
	for _, invalid := range [][]byte{nil, file[:31], file[:len(file)-1], append(bytes.Clone(file), 0)} {
		if got, err := keyfile.Open(passphrase, invalid); err == nil || got != nil {
			t.Fatalf("accepted file with length %d", len(invalid))
		}
	}
	for _, tc := range []struct {
		name   string
		offset int
		value  byte
	}{
		{"magic", 0, 'X'},
		{"version", 4, 2},
		{"zero threads", 5, 0},
		{"oversized memory cost", 6, 0xff},
		{"oversized time cost", 10, 0xff},
		{"inconsistent header length", 15, 1},
	} {
		t.Run(tc.name, func(t *testing.T) {
			invalid := bytes.Clone(file)
			invalid[tc.offset] = tc.value
			if got, err := keyfile.Open(passphrase, invalid); err == nil || got != nil {
				t.Fatalf("expected rejection, got %x, %v", got, err)
			}
		})
	}
}

func TestSealRejectsInvalidInput(t *testing.T) {
	passphrase := []byte("test passphrase")
	seed := make([]byte, mlkem.SeedSize)
	for _, tc := range []struct {
		name                     string
		passphrase, seed, header []byte
		params                   keyfile.Params
	}{
		{"empty passphrase", nil, seed, nil, keyfile.DefaultParams},
		{"short seed", passphrase, seed[:mlkem.SeedSize-1], nil, keyfile.DefaultParams},
		{"oversized header", passphrase, seed, make([]byte, 65536), keyfile.DefaultParams},
		{"invalid Argon2id costs", passphrase, seed, nil, keyfile.Params{}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			if file, err := keyfile.Seal(tc.passphrase, tc.seed, tc.header, tc.params); err == nil || file != nil {
				t.Fatalf("expected rejection, got %x, %v", file, err)
			}
		})
	}
}
