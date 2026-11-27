// Package id derives stable device identifiers from Ed25519 public keys.
//
// The identifier is the first 16 bytes of BLAKE2b-256(public key). It is
// displayed as unpadded base32 plus a 4 character checksum so that users can
// copy and compare it by hand.
package id

import (
	"crypto/ed25519"
	"crypto/sha256"
	"encoding/base32"
	"errors"
	"fmt"
	"strings"
	"unicode"

	"golang.org/x/crypto/blake2b"
)

// Size is the byte length of a device identifier.
const Size = 16

const (
	bodyLen     = 26 // base32 of 16 bytes, no padding
	checksumLen = 4
	encodedLen  = bodyLen + checksumLen
)

var (
	b32 = base32.StdEncoding.WithPadding(base32.NoPadding)

	// ErrMalformed is returned when an encoded identifier cannot be parsed.
	ErrMalformed = errors.New("id: malformed device id")
	// ErrChecksum is returned when the checksum does not match.
	ErrChecksum = errors.New("id: checksum mismatch")
)

// FromEd25519 derives the device identifier for an Ed25519 public key.
func FromEd25519(pub ed25519.PublicKey) ([Size]byte, error) {
	var out [Size]byte
	if len(pub) != ed25519.PublicKeySize {
		return out, fmt.Errorf("id: public key must be %d bytes, got %d", ed25519.PublicKeySize, len(pub))
	}
	sum := blake2b.Sum256(pub)
	copy(out[:], sum[:Size])
	return out, nil
}

// MustFromEd25519 is FromEd25519 for callers that already validated the key.
func MustFromEd25519(pub ed25519.PublicKey) [Size]byte {
	v, err := FromEd25519(pub)
	if err != nil {
		panic(err)
	}
	return v
}

// Encode renders an identifier as 30 base32 characters (26 body + 4 checksum).
func Encode(v [Size]byte) string {
	sum := sha256.Sum256(v[:])
	checksum := b32.EncodeToString(sum[:3])[:checksumLen]
	return b32.EncodeToString(v[:]) + checksum
}

// Decode parses an identifier produced by Encode. Separators ("-", " ", ":")
// and case are ignored so users can paste grouped or lower case values.
func Decode(s string) ([Size]byte, error) {
	var out [Size]byte

	clean := strings.Map(func(r rune) rune {
		switch r {
		case '-', ' ', ':', '\t', '\n', '\r':
			return -1
		}
		return unicode.ToUpper(r)
	}, s)

	if len(clean) != encodedLen {
		return out, fmt.Errorf("%w: want %d characters, got %d", ErrMalformed, encodedLen, len(clean))
	}

	raw, err := b32.DecodeString(clean[:bodyLen])
	if err != nil || len(raw) != Size {
		return out, ErrMalformed
	}
	copy(out[:], raw)

	sum := sha256.Sum256(out[:])
	want := b32.EncodeToString(sum[:3])[:checksumLen]
	if clean[bodyLen:] != want {
		return out, ErrChecksum
	}
	return out, nil
}

// Group formats an encoded identifier into 5 character groups for display.
func Group(encoded string) string {
	if len(encoded) != encodedLen {
		return encoded
	}
	var b strings.Builder
	for i := 0; i < len(encoded); i += 5 {
		if i > 0 {
			b.WriteByte('-')
		}
		end := i + 5
		if end > len(encoded) {
			end = len(encoded)
		}
		b.WriteString(encoded[i:end])
	}
	return b.String()
}
