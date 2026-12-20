package keyfile

import (
	"bytes"
	"crypto/mlkem"
	"errors"
	"testing"
)

func TestRoundTrip(t *testing.T) {
	dk, err := mlkem.GenerateKey768()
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

func TestDecodeRejectsWrongSize(t *testing.T) {
	dk, _ := mlkem.GenerateKey768()
	file := Encode(dk)
	for _, bad := range [][]byte{nil, file[:Size-1], append(append([]byte{}, file...), '\n')} {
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
			return
		}
		if !bytes.Equal(Encode(dk), in) {
			t.Fatal("re-encoding differs")
		}
	})
}
