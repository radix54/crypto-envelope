package wrap

import (
	"bytes"
	"crypto/aes"
	"crypto/cipher"
	"crypto/rand"
	"encoding/hex"
	"encoding/json"
	"errors"
	"os"
	"testing"
)

// vector is one known-answer test of ../testdata/wrap-v1.json, computed with
// Python's cryptography package (testdata/README.md). Fields are hex.
type vector struct {
	Key, Nonce, Plaintext, AAD, Sealed string
}

func TestKnownAnswer(t *testing.T) {
	for i, v := range loadVectors(t) {
		key, nonce, plaintext, aad, sealed := unhex(t, v.Key), unhex(t, v.Nonce), unhex(t, v.Plaintext), unhex(t, v.AAD), unhex(t, v.Sealed)
		got, err := sealWithNonce(key, nonce, plaintext, aad)
		if err != nil || !bytes.Equal(got, sealed) {
			t.Errorf("vector %d: sealWithNonce = %x, %v; want %x", i, got, err, sealed)
		}
		opened, err := Open(key, sealed, aad)
		if err != nil || !bytes.Equal(opened, plaintext) {
			t.Errorf("vector %d: Open = %x, %v; want %x", i, opened, err, plaintext)
		}
	}
}

func TestRoundTrip(t *testing.T) {
	key := newKey(t)
	aad := []byte("apocm/keph/v1 and a round id")
	for _, n := range []int{0, 1, 32, 3300} {
		plaintext := bytes.Repeat([]byte{'x'}, n)
		sealed, err := Seal(key, plaintext, aad)
		if err != nil {
			t.Fatalf("n=%d: Seal: %v", n, err)
		}
		if len(sealed) != n+Overhead {
			t.Errorf("n=%d: sealed is %d bytes, want %d", n, len(sealed), n+Overhead)
		}
		got, err := Open(key, sealed, aad)
		if err != nil || !bytes.Equal(got, plaintext) {
			t.Errorf("n=%d: Open = %d bytes, %v", n, len(got), err)
		}
	}
}

// TestSealLayout opens Seal's output with crypto/cipher directly, taking the
// first NonceSize bytes as the nonce: the layout is nonce || ciphertext || tag.
func TestSealLayout(t *testing.T) {
	key := newKey(t)
	sealed, err := Seal(key, []byte("secret"), []byte("aad"))
	if err != nil {
		t.Fatal(err)
	}
	block, err := aes.NewCipher(key)
	if err != nil {
		t.Fatal(err)
	}
	aead, err := cipher.NewGCM(block)
	if err != nil {
		t.Fatal(err)
	}
	got, err := aead.Open(nil, sealed[:NonceSize], sealed[NonceSize:], []byte("aad"))
	if err != nil || string(got) != "secret" {
		t.Fatalf("plain AES-GCM opens %q, %v", got, err)
	}
}

func TestSealUsesFreshNonces(t *testing.T) {
	key := newKey(t)
	first, err := Seal(key, []byte("same"), nil)
	if err != nil {
		t.Fatal(err)
	}
	second, err := Seal(key, []byte("same"), nil)
	if err != nil {
		t.Fatal(err)
	}
	if bytes.Equal(first[:NonceSize], second[:NonceSize]) {
		t.Fatal("two seals share a nonce")
	}
}

// TestOpenRejectsOtherAAD checks that a value copied to another row, or
// opened without its AAD, fails.
func TestOpenRejectsOtherAAD(t *testing.T) {
	key := newKey(t)
	rowA := append([]byte("apocm/keph/v1"), bytes.Repeat([]byte{1}, 16)...)
	rowB := append([]byte("apocm/keph/v1"), bytes.Repeat([]byte{2}, 16)...)
	sealed, err := Seal(key, []byte("k_eph"), rowA)
	if err != nil {
		t.Fatal(err)
	}
	for name, aad := range map[string][]byte{"other row": rowB, "no aad": nil} {
		if _, err := Open(key, sealed, aad); !errors.Is(err, ErrOpen) {
			t.Errorf("%s: err = %v, want ErrOpen", name, err)
		}
	}
}

func TestOpenRejectsFlippedBits(t *testing.T) {
	key := newKey(t)
	aad := []byte("row")
	sealed, err := Seal(key, make([]byte, 32), aad)
	if err != nil {
		t.Fatal(err)
	}
	for bit := range len(sealed) * 8 {
		bad := bytes.Clone(sealed)
		bad[bit/8] ^= 1 << (bit % 8)
		if _, err := Open(key, bad, aad); !errors.Is(err, ErrOpen) {
			t.Fatalf("bit %d flipped: err = %v, want ErrOpen", bit, err)
		}
	}
}

func TestOpenRejectsWrongKey(t *testing.T) {
	sealed, err := Seal(newKey(t), []byte("secret"), nil)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := Open(newKey(t), sealed, nil); !errors.Is(err, ErrOpen) {
		t.Fatalf("err = %v, want ErrOpen", err)
	}
}

func TestRejectsWrongSizes(t *testing.T) {
	for _, n := range []int{0, 16, 24, 31, 33} {
		key := make([]byte, n)
		if _, err := Seal(key, nil, nil); !errors.Is(err, ErrKeySize) {
			t.Errorf("Seal with a %d-byte key: err = %v, want ErrKeySize", n, err)
		}
		if _, err := Open(key, make([]byte, Overhead), nil); !errors.Is(err, ErrKeySize) {
			t.Errorf("Open with a %d-byte key: err = %v, want ErrKeySize", n, err)
		}
	}
	key := newKey(t)
	for _, n := range []int{0, 1, NonceSize, Overhead - 1} {
		if _, err := Open(key, make([]byte, n), nil); !errors.Is(err, ErrOpen) {
			t.Errorf("Open of %d bytes: err = %v, want ErrOpen", n, err)
		}
	}
}

// FuzzOpen feeds arbitrary sealed values and AADs to Open under a fixed key.
// Whatever opens must be exactly what Seal makes with that nonce.
func FuzzOpen(f *testing.F) {
	v := loadVectors(f)[0]
	key := unhex(f, v.Key)
	f.Add(unhex(f, v.Sealed), unhex(f, v.AAD))
	f.Add([]byte{}, []byte{})
	f.Fuzz(func(t *testing.T, sealed, aad []byte) {
		plaintext, err := Open(key, sealed, aad)
		if err != nil {
			if !errors.Is(err, ErrOpen) {
				t.Fatalf("unexpected error %v", err)
			}
			return
		}
		again, err := sealWithNonce(key, sealed[:NonceSize], plaintext, aad)
		if err != nil || !bytes.Equal(again, sealed) {
			t.Fatal("Open accepted a value that Seal would not produce")
		}
	})
}

func newKey(t *testing.T) []byte {
	t.Helper()
	key := make([]byte, KeySize)
	if _, err := rand.Read(key); err != nil {
		t.Fatal(err)
	}
	return key
}

func loadVectors(tb testing.TB) []vector {
	tb.Helper()
	data, err := os.ReadFile("../testdata/wrap-v1.json")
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
