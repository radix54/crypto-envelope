package pad

import (
	"bytes"
	"errors"
	"testing"
)

func TestPadLayout(t *testing.T) {
	p, err := Pad([]byte("hi"))
	if err != nil {
		t.Fatal(err)
	}
	if len(p) != Size {
		t.Fatalf("len = %d, want %d", len(p), Size)
	}
	if p[0] != 'h' || p[1] != 'i' || p[2] != marker {
		t.Fatalf("prefix = %v", p[:3])
	}
	if !bytes.Equal(p[3:], make([]byte, Size-3)) {
		t.Fatal("tail is not all zero")
	}
	if _, err := Pad(make([]byte, MaxMessage+1)); !errors.Is(err, ErrTooLong) {
		t.Fatalf("over-long: err = %v", err)
	}
}

func skipIfNotImplemented(t *testing.T) {
	t.Helper()
	if _, err := Unpad(make([]byte, Size)); errors.Is(err, ErrNotImplemented) {
		t.Skip("Unpad is not written yet")
	}
}

func TestUnpadRoundTrip(t *testing.T) {
	skipIfNotImplemented(t)
	for _, n := range []int{0, 1, 100, MaxMessage} {
		msg := bytes.Repeat([]byte{'a'}, n)
		p, _ := Pad(msg)
		got, err := Unpad(p)
		if err != nil || !bytes.Equal(got, msg) {
			t.Fatalf("n=%d: got %d bytes, err %v", n, len(got), err)
		}
		p[0] ^= 1 // the result must not alias the input
		if n > 0 && got[0] != 'a' {
			t.Fatalf("n=%d: Unpad result aliases its input", n)
		}
	}
}

func TestUnpadRejects(t *testing.T) {
	skipIfNotImplemented(t)
	valid, _ := Pad([]byte("ok"))
	trailing := bytes.Clone(valid)
	trailing[Size-1] = 1
	noMarker := make([]byte, Size)
	wrongMarker := bytes.Clone(valid)
	wrongMarker[2] = 0x81
	cases := map[string][]byte{
		"short":         valid[:Size-1],
		"long":          append(bytes.Clone(valid), 0),
		"all zero":      noMarker,
		"byte after 80": trailing,
		"wrong marker":  wrongMarker,
	}
	for name, in := range cases {
		if _, err := Unpad(in); !errors.Is(err, ErrBadPadding) {
			t.Errorf("%s: err = %v, want ErrBadPadding", name, err)
		}
	}
}

func FuzzUnpad(f *testing.F) {
	valid, _ := Pad([]byte("seed"))
	f.Add(valid)
	f.Fuzz(func(t *testing.T, in []byte) {
		msg, err := Unpad(in)
		if err != nil {
			return
		}
		again, _ := Pad(msg)
		if !bytes.Equal(again, in) {
			t.Fatalf("Unpad accepted a block that Pad would not produce")
		}
	})
}
