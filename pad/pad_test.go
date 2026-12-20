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
}

func TestPadRejects(t *testing.T) {
	cases := map[string]struct {
		msg  []byte
		want error
	}{
		"nil":      {nil, ErrEmpty},
		"empty":    {[]byte{}, ErrEmpty},
		"too long": {make([]byte, MaxMessage+1), ErrTooLong},
	}
	for name, tc := range cases {
		if _, err := Pad(tc.msg); !errors.Is(err, tc.want) {
			t.Errorf("%s: err = %v, want %v", name, err, tc.want)
		}
	}
}

func TestUnpadRoundTrip(t *testing.T) {
	for _, n := range []int{1, 2, 100, MaxMessage} {
		msg := bytes.Repeat([]byte{'a'}, n)
		p, err := Pad(msg)
		if err != nil {
			t.Fatalf("n=%d: Pad: %v", n, err)
		}
		got, err := Unpad(p)
		if err != nil || !bytes.Equal(got, msg) {
			t.Fatalf("n=%d: got %d bytes, err %v", n, len(got), err)
		}
		p[0] ^= 1 // the result must not alias the input
		if got[0] != 'a' {
			t.Fatalf("n=%d: Unpad result aliases its input", n)
		}
	}
}

// TestUnpadMessageBytes checks that zero and 0x80 bytes inside the message stay
// in the message: only the last non-zero byte of the block is the marker.
func TestUnpadMessageBytes(t *testing.T) {
	for _, msg := range [][]byte{{0}, {'a', 0, 0}, {marker}, {'a', marker}, {0, marker, 0}} {
		p, err := Pad(msg)
		if err != nil {
			t.Fatalf("%x: Pad: %v", msg, err)
		}
		got, err := Unpad(p)
		if err != nil || !bytes.Equal(got, msg) {
			t.Errorf("%x: Unpad = %x, %v", msg, got, err)
		}
	}
}

func TestUnpadRejects(t *testing.T) {
	valid, _ := Pad([]byte("ok"))
	trailing := bytes.Clone(valid)
	trailing[Size-1] = 1
	noMarker := make([]byte, Size)
	emptyMessage := make([]byte, Size)
	emptyMessage[0] = marker
	wrongMarker := bytes.Clone(valid)
	wrongMarker[2] = 0x81
	cases := map[string][]byte{
		"nil":           nil,
		"short":         valid[:Size-1],
		"long":          append(bytes.Clone(valid), 0),
		"all zero":      noMarker,
		"empty message": emptyMessage,
		"byte after 80": trailing,
		"wrong marker":  wrongMarker,
		"no padding":    bytes.Repeat([]byte{'a'}, Size),
	}
	for name, in := range cases {
		if _, err := Unpad(in); !errors.Is(err, ErrBadPadding) {
			t.Errorf("%s: err = %v, want ErrBadPadding", name, err)
		}
	}
}

// FuzzUnpad checks Unpad against an independent definition of a valid block:
// exactly Size bytes which, once trailing zeros are removed, end in 0x80 with
// at least one byte before it. Whatever Unpad accepts must also re-pad to the
// same block, and the result must not share memory with the input.
func FuzzUnpad(f *testing.F) {
	valid, _ := Pad([]byte("seed"))
	longest, _ := Pad(bytes.Repeat([]byte{'a'}, MaxMessage))
	emptyMessage := make([]byte, Size)
	emptyMessage[0] = marker
	f.Add(valid)
	f.Add(longest)
	f.Add(emptyMessage)
	f.Add(make([]byte, Size))
	f.Fuzz(func(t *testing.T, in []byte) {
		trimmed := bytes.TrimRight(in, "\x00")
		wantValid := len(in) == Size && len(trimmed) >= 2 && trimmed[len(trimmed)-1] == marker

		block := bytes.Clone(in) // the fuzzing engine's input must not be modified
		msg, err := Unpad(block)
		if (err == nil) != wantValid {
			t.Fatalf("Unpad error = %v, but the block is valid = %v", err, wantValid)
		}
		if err != nil {
			if !errors.Is(err, ErrBadPadding) {
				t.Fatalf("unexpected error %v", err)
			}
			return
		}
		if len(msg) < 1 || len(msg) > MaxMessage {
			t.Fatalf("accepted a %d-byte message", len(msg))
		}
		again, err := Pad(msg)
		if err != nil || !bytes.Equal(again, in) {
			t.Fatal("Unpad accepted a block that Pad would not produce")
		}
		block[0] ^= 1
		if msg[0] != in[0] {
			t.Fatal("Unpad result aliases its input")
		}
	})
}
