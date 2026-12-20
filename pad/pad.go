// Package pad implements ISO/IEC 7816-4 padding to a fixed block of 2048 bytes:
// the message, one 0x80 byte, then zero bytes. Every padded message has the
// same length, so ciphertext sizes reveal nothing about the feedback.
//
// A message holds 1 to 2047 bytes. Pad and Unpad accept exactly the same
// messages: Unpad(Pad(m)) returns m, and Unpad refuses every block that Pad
// cannot produce.
package pad

import (
	"bytes"
	"errors"
)

const (
	// Size is the length of every padded message.
	Size = 2048
	// MaxMessage is the longest message that fits: one byte goes to the 0x80 marker.
	MaxMessage = Size - 1
	marker     = 0x80
)

var (
	// ErrEmpty means the message has no bytes: anon-fb has no empty feedback.
	ErrEmpty = errors.New("pad: empty message")
	// ErrTooLong means the message does not fit in one block.
	ErrTooLong = errors.New("pad: message longer than 2047 bytes")
	// ErrBadPadding means the input is not a valid padded block.
	ErrBadPadding = errors.New("pad: invalid padding")
)

// Pad returns msg followed by 0x80 and zero bytes, 2048 bytes in total. It
// refuses an empty message (ErrEmpty) and one longer than MaxMessage
// (ErrTooLong).
func Pad(msg []byte) ([]byte, error) {
	if len(msg) == 0 {
		return nil, ErrEmpty
	}
	if len(msg) > MaxMessage {
		return nil, ErrTooLong
	}
	out := make([]byte, Size)
	copy(out, msg)
	out[len(msg)] = marker
	return out, nil
}

// Unpad strips the padding from a 2048-byte block and returns a copy of the
// message. It is strict: the block must be exactly Size bytes, the last
// non-zero byte must be 0x80 with at least one message byte before it, and
// every byte after it must be 0x00. Anything else returns ErrBadPadding.
//
// Unpad runs only on plaintext that AES-GCM has already authenticated, so its
// running time may depend on the message length.
func Unpad(p []byte) ([]byte, error) {
	if len(p) != Size {
		return nil, ErrBadPadding
	}
	end := len(p) - 1
	for end >= 0 && p[end] == 0 {
		end--
	}
	// end is now the index of the last non-zero byte, or -1 if there is none.
	if end < 1 || p[end] != marker {
		return nil, ErrBadPadding
	}
	return bytes.Clone(p[:end]), nil
}
