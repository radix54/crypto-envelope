// Package pad implements ISO/IEC 7816-4 padding to a fixed block of 2048 bytes:
// the message, one 0x80 byte, then zero bytes. Every padded message has the
// same length, so ciphertext sizes reveal nothing about the feedback.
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
	// ErrTooLong means the message does not fit in one block.
	ErrTooLong = errors.New("pad: message longer than 2047 bytes")
	// ErrBadPadding means the input is not a valid padded block.
	ErrBadPadding = errors.New("pad: invalid padding")
)

// Pad returns msg followed by 0x80 and zero bytes, 2048 bytes in total.
func Pad(msg []byte) ([]byte, error) {
	if len(msg) > MaxMessage {
		return nil, ErrTooLong
	}
	out := make([]byte, Size)
	copy(out, msg)
	out[len(msg)] = marker
	return out, nil
}

// Unpad strips the padding from a 2048-byte block and returns the message.
//
// It must be strict: the block must be exactly Size bytes, the last non-zero
// byte must be 0x80, and every byte after it must be 0x00. Anything else
// returns ErrBadPadding. The returned slice must not alias p.
func Unpad(p []byte) ([]byte, error) {
	if len(p) != Size {
		return nil, ErrBadPadding
	}
	for i := len(p) - 1; i >= 0; i-- {
		switch p[i] {
		case 0:
			continue
		case marker:
			return bytes.Clone(p[:i]), nil
		default:
			return nil, ErrBadPadding
		}
	}
	return nil, ErrBadPadding
}
