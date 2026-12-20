package kem

import (
	"bytes"
	"crypto/mlkem"
	"crypto/mlkem/mlkemtest"
	"encoding/hex"
	"encoding/json"
	"errors"
	"os"
	"testing"
)

// vector is one known-answer test of ../testdata/kem-v1.json (see
// testdata/README.md). Seed and Random fix ML-KEM's randomness; KMsg and Nonce
// are the HKDF output. Fields are hex.
type vector struct {
	Seed, Random, Plaintext, AAD, SharedKey, KMsg, Nonce, C0, CT string
}

// TestKnownAnswer rebuilds every vector step by step: the key from the seed,
// (ss, c0) from the fixed encapsulation randomness, k_msg || nonce from ss,
// then ct. Finally Open must recover the plaintext.
func TestKnownAnswer(t *testing.T) {
	for i, v := range loadVectors(t) {
		seed, plaintext, aad := unhex(t, v.Seed), unhex(t, v.Plaintext), unhex(t, v.AAD)
		ss, c0, ct := unhex(t, v.SharedKey), unhex(t, v.C0), unhex(t, v.CT)

		dk, err := mlkem.NewDecapsulationKey1024(seed)
		if err != nil {
			t.Fatalf("vector %d: %v", i, err)
		}
		gotSS, gotC0, err := mlkemtest.Encapsulate1024(dk.EncapsulationKey(), unhex(t, v.Random))
		if err != nil || !bytes.Equal(gotSS, ss) || !bytes.Equal(gotC0, c0) {
			t.Errorf("vector %d: encapsulation differs (err %v)", i, err)
		}
		okm, err := deriveKey(ss)
		if err != nil || !bytes.Equal(okm, unhex(t, v.KMsg+v.Nonce)) {
			t.Errorf("vector %d: deriveKey = %x, %v", i, okm, err)
		}
		gotCT, err := sealWithSharedKey(bytes.Clone(ss), plaintext, aad)
		if err != nil || !bytes.Equal(gotCT, ct) {
			t.Errorf("vector %d: sealWithSharedKey = %x, %v", i, gotCT, err)
		}
		opened, err := Open(seed, c0, ct, aad)
		if err != nil || !bytes.Equal(opened, plaintext) {
			t.Errorf("vector %d: Open = %x, %v", i, opened, err)
		}
	}
}

func TestRoundTrip(t *testing.T) {
	dk := newKey(t)
	ek, seed := dk.EncapsulationKey().Bytes(), dk.Bytes()
	aad := bytes.Repeat([]byte{7}, 51)
	for _, n := range []int{0, 1, 2048} {
		plaintext := bytes.Repeat([]byte{'p'}, n)
		c0, ct, err := Seal(ek, plaintext, aad)
		if err != nil {
			t.Fatalf("n=%d: Seal: %v", n, err)
		}
		if len(c0) != CiphertextSize || len(ct) != n+TagSize {
			t.Errorf("n=%d: c0 is %d bytes and ct %d", n, len(c0), len(ct))
		}
		got, err := Open(seed, c0, ct, aad)
		if err != nil || !bytes.Equal(got, plaintext) {
			t.Errorf("n=%d: Open = %d bytes, %v", n, len(got), err)
		}
	}
}

func TestSealIsRandomized(t *testing.T) {
	ek := newKey(t).EncapsulationKey().Bytes()
	first, _, err := Seal(ek, []byte("same"), nil)
	if err != nil {
		t.Fatal(err)
	}
	second, _, err := Seal(ek, []byte("same"), nil)
	if err != nil {
		t.Fatal(err)
	}
	if bytes.Equal(first, second) {
		t.Fatal("two seals share c0")
	}
}

// TestOpenRejectsChanges changes every byte of c0, every bit of ct, the AAD and
// the key. Each change must fail with ErrOpen.
func TestOpenRejectsChanges(t *testing.T) {
	dk := newKey(t)
	seed := dk.Bytes()
	aad := []byte("header")
	c0, ct, err := Seal(dk.EncapsulationKey().Bytes(), make([]byte, 32), aad)
	if err != nil {
		t.Fatal(err)
	}
	for i := range c0 {
		bad := bytes.Clone(c0)
		bad[i] ^= 1
		if _, err := Open(seed, bad, ct, aad); !errors.Is(err, ErrOpen) {
			t.Fatalf("c0 byte %d changed: err = %v, want ErrOpen", i, err)
		}
	}
	for bit := range len(ct) * 8 {
		bad := bytes.Clone(ct)
		bad[bit/8] ^= 1 << (bit % 8)
		if _, err := Open(seed, c0, bad, aad); !errors.Is(err, ErrOpen) {
			t.Fatalf("ct bit %d flipped: err = %v, want ErrOpen", bit, err)
		}
	}
	for name, other := range map[string][]byte{"other header": []byte("headex"), "no aad": nil} {
		if _, err := Open(seed, c0, ct, other); !errors.Is(err, ErrOpen) {
			t.Errorf("%s: err = %v, want ErrOpen", name, err)
		}
	}
	if _, err := Open(newKey(t).Bytes(), c0, ct, aad); !errors.Is(err, ErrOpen) {
		t.Errorf("other key: err = %v, want ErrOpen", err)
	}
}

func TestSealRejectsBadKey(t *testing.T) {
	cases := map[string][]byte{
		"empty": nil,
		"short": make([]byte, EncapsulationKeySize-1),
		"long":  make([]byte, EncapsulationKeySize+1),
		// 0xfff is not below the ML-KEM modulus 3329, so FIPS 203 rejects it.
		"not reduced": bytes.Repeat([]byte{0xff}, EncapsulationKeySize),
	}
	for name, ek := range cases {
		if _, _, err := Seal(ek, []byte("x"), nil); !errors.Is(err, ErrKey) {
			t.Errorf("%s: err = %v, want ErrKey", name, err)
		}
	}
}

func TestOpenRejectsWrongSizes(t *testing.T) {
	seed := newKey(t).Bytes()
	c0 := make([]byte, CiphertextSize)
	ct := make([]byte, TagSize)
	cases := map[string][3][]byte{
		"short seed": {seed[:SeedSize-1], c0, ct},
		"long seed":  {append(bytes.Clone(seed), 0), c0, ct},
		"short c0":   {seed, c0[:CiphertextSize-1], ct},
		"long c0":    {seed, append(bytes.Clone(c0), 0), ct},
		"short ct":   {seed, c0, ct[:TagSize-1]},
		"no ct":      {seed, c0, nil},
	}
	for name, in := range cases {
		if _, err := Open(in[0], in[1], in[2], nil); !errors.Is(err, ErrSize) {
			t.Errorf("%s: err = %v, want ErrSize", name, err)
		}
	}
}

// TestSharedKeyErased checks that sealing erases the ss it was given.
func TestSharedKeyErased(t *testing.T) {
	ss := bytes.Repeat([]byte{0x5a}, 32)
	if _, err := sealWithSharedKey(ss, []byte("x"), nil); err != nil {
		t.Fatal(err)
	}
	if !bytes.Equal(ss, make([]byte, 32)) {
		t.Fatal("ss was not erased")
	}
}

// FuzzOpen feeds arbitrary c0, ct and aad to Open under the first vector's
// seed. Whatever opens must encrypt again to the same ct under the key that c0
// decapsulates to.
func FuzzOpen(f *testing.F) {
	v := loadVectors(f)[0]
	seed := unhex(f, v.Seed)
	dk, err := mlkem.NewDecapsulationKey1024(seed)
	if err != nil {
		f.Fatal(err)
	}
	f.Add(unhex(f, v.C0), unhex(f, v.CT), unhex(f, v.AAD))
	f.Add([]byte{}, []byte{}, []byte{})
	f.Fuzz(func(t *testing.T, c0, ct, aad []byte) {
		plaintext, err := Open(seed, c0, ct, aad)
		if err != nil {
			if !errors.Is(err, ErrSize) && !errors.Is(err, ErrOpen) {
				t.Fatalf("unexpected error %v", err)
			}
			return
		}
		ss, err := dk.Decapsulate(c0)
		if err != nil {
			t.Fatal(err)
		}
		again, err := sealWithSharedKey(ss, plaintext, aad)
		if err != nil || !bytes.Equal(again, ct) {
			t.Fatal("Open accepted a ciphertext that sealing would not produce")
		}
	})
}

func newKey(t *testing.T) *mlkem.DecapsulationKey1024 {
	t.Helper()
	dk, err := mlkem.GenerateKey1024()
	if err != nil {
		t.Fatal(err)
	}
	return dk
}

func loadVectors(tb testing.TB) []vector {
	tb.Helper()
	data, err := os.ReadFile("../testdata/kem-v1.json")
	if err != nil {
		tb.Fatal(err)
	}
	var vectors []vector
	if err := json.Unmarshal(data, &vectors); err != nil {
		tb.Fatal(err)
	}
	if len(vectors) == 0 {
		tb.Fatal("no test vectors")
	}
	return vectors
}

func unhex(tb testing.TB, s string) []byte {
	tb.Helper()
	b, err := hex.DecodeString(s)
	if err != nil {
		tb.Fatal(err)
	}
	return b
}
