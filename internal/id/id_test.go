package id

import (
	"crypto/ed25519"
	"crypto/rand"
	"testing"
)

func TestDeriveAndRoundTrip(t *testing.T) {
	pub, _, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatalf("key: %v", err)
	}

	first, err := FromEd25519(pub)
	if err != nil {
		t.Fatalf("derive: %v", err)
	}
	second, err := FromEd25519(pub)
	if err != nil {
		t.Fatalf("derive again: %v", err)
	}
	if first != second {
		t.Fatal("derivation must be deterministic")
	}

	encoded := Encode(first)
	if len(encoded) != encodedLen {
		t.Fatalf("encoded length %d, want %d", len(encoded), encodedLen)
	}

	decoded, err := Decode(Group(encoded))
	if err != nil {
		t.Fatalf("decode grouped: %v", err)
	}
	if decoded != first {
		t.Fatal("round trip mismatch")
	}

	lower, err := Decode(toLower(encoded))
	if err != nil {
		t.Fatalf("decode lower case: %v", err)
	}
	if lower != first {
		t.Fatal("lower case round trip mismatch")
	}
}

func TestDecodeRejectsBadChecksum(t *testing.T) {
	pub, _, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatalf("key: %v", err)
	}
	v, err := FromEd25519(pub)
	if err != nil {
		t.Fatalf("derive: %v", err)
	}
	encoded := Encode(v)

	last := encoded[len(encoded)-1]
	replacement := byte('A')
	if last == 'A' {
		replacement = 'B'
	}
	tampered := encoded[:len(encoded)-1] + string(replacement)

	if _, err := Decode(tampered); err == nil {
		t.Fatal("expected checksum error")
	}
}

func TestDecodeRejectsShortInput(t *testing.T) {
	if _, err := Decode("ABC"); err == nil {
		t.Fatal("expected malformed error")
	}
}

func toLower(s string) string {
	b := []byte(s)
	for i := range b {
		if b[i] >= 'A' && b[i] <= 'Z' {
			b[i] += 'a' - 'A'
		}
	}
	return string(b)
}
