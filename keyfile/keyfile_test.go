package keyfile

import (
	"bytes"
	"crypto/mlkem"
	"crypto/sha3"
	"encoding/hex"
	"encoding/json"
	"errors"
	"os"
	"testing"

	"github.com/radix54/crypto-envelope/kem"
)

// vector is one known-answer test of ../testdata/keyfile-v1.json (see
// testdata/README.md): a key file and the SHA3-256 hash of the encapsulation
// key it holds. Fields are hex.
type vector struct {
	Seed, EKHash string
}

func TestKnownAnswer(t *testing.T) {
	data, err := os.ReadFile("../testdata/keyfile-v1.json")
	if err != nil {
		t.Fatal(err)
	}
	var vectors []vector
	if err := json.Unmarshal(data, &vectors); err != nil || len(vectors) == 0 {
		t.Fatalf("no test vectors: %v", err)
	}
	for i, v := range vectors {
		file, err := hex.DecodeString(v.Seed)
		if err != nil {
			t.Fatal(err)
		}
		dk, err := Decode(file)
		if err != nil {
			t.Fatalf("vector %d: %v", i, err)
		}
		if got := sha3.Sum256(dk.EncapsulationKey().Bytes()); hex.EncodeToString(got[:]) != v.EKHash {
			t.Errorf("vector %d: encapsulation key hash = %x, want %s", i, got, v.EKHash)
		}
		if !bytes.Equal(Encode(dk), file) {
			t.Errorf("vector %d: Encode does not give the file back", i)
		}
	}
}

func TestRoundTrip(t *testing.T) {
	dk, err := mlkem.GenerateKey1024()
	if err != nil {
		t.Fatal(err)
	}
	file := Encode(dk)
	if len(file) != Size {
		t.Fatalf("len = %d, want %d", len(file), Size)
	}
	got, err := Decode(file)
	if err != nil {
		t.Fatal(err)
	}
	if !bytes.Equal(got.EncapsulationKey().Bytes(), dk.EncapsulationKey().Bytes()) {
		t.Fatal("decoded key has a different encapsulation key")
	}
	// The decoded key must open what the original key's public half sealed.
	ss, c0 := dk.EncapsulationKey().Encapsulate()
	ss2, err := got.Decapsulate(c0)
	if err != nil || !bytes.Equal(ss, ss2) {
		t.Fatal("decoded key does not decapsulate")
	}
}

// TestFileOpensWhatItsKeySealed follows the Evaluator: an item sealed to the
// public key of a key file opens with the file's bytes (PLAN 11).
func TestFileOpensWhatItsKeySealed(t *testing.T) {
	dk, err := mlkem.GenerateKey1024()
	if err != nil {
		t.Fatal(err)
	}
	file := Encode(dk)
	decoded, err := Decode(file)
	if err != nil {
		t.Fatal(err)
	}
	header := bytes.Repeat([]byte{1}, 51)
	c0, ct, err := kem.Seal(decoded.EncapsulationKey().Bytes(), []byte("feedback"), header)
	if err != nil {
		t.Fatal(err)
	}
	got, err := kem.Open(file, c0, ct, header)
	if err != nil || string(got) != "feedback" {
		t.Fatalf("kem.Open = %q, %v", got, err)
	}
}

func TestDecodeRejectsWrongSize(t *testing.T) {
	dk, err := mlkem.GenerateKey1024()
	if err != nil {
		t.Fatal(err)
	}
	file := Encode(dk)
	for _, bad := range [][]byte{nil, file[:Size-1], append(bytes.Clone(file), '\n')} {
		if _, err := Decode(bad); !errors.Is(err, ErrSize) {
			t.Errorf("len %d: err = %v, want ErrSize", len(bad), err)
		}
	}
}

func FuzzDecode(f *testing.F) {
	f.Add(make([]byte, Size))
	f.Fuzz(func(t *testing.T, in []byte) {
		dk, err := Decode(in)
		if err != nil {
			if !errors.Is(err, ErrSize) || len(in) == Size {
				t.Fatalf("len %d: unexpected error %v", len(in), err)
			}
			return
		}
		if !bytes.Equal(Encode(dk), in) {
			t.Fatal("re-encoding differs")
		}
	})
}
