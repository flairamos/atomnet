package certs

import (
	"strings"
	"testing"
)

func TestVerifyPinnedAcceptsCommonFingerprintForms(t *testing.T) {
	cert, _, _, fingerprint, err := Generate("relay.test")
	if err != nil {
		t.Fatalf("Generate: %v", err)
	}
	raw := [][]byte{cert.Certificate[0]}

	for _, form := range []string{
		fingerprint,
		strings.ToLower(fingerprint),
		strings.ReplaceAll(fingerprint, ":", "-"),
		strings.ReplaceAll(fingerprint, ":", " "),
	} {
		if err := VerifyPinned(form)(raw, nil); err != nil {
			t.Fatalf("VerifyPinned(%q): %v", form, err)
		}
	}

	if err := VerifyPinned("00:11")(raw, nil); err == nil {
		t.Fatal("a malformed pinned fingerprint must fail")
	}
	if err := VerifyPinned(strings.Repeat("00", 32))(nil, nil); err == nil {
		t.Fatal("an empty certificate chain must fail")
	}
	wrong := strings.Repeat("00", 32)
	if err := VerifyPinned(wrong)(raw, nil); err == nil {
		t.Fatal("a wrong fingerprint must fail")
	}
}

func TestParseFingerprintRoundTrip(t *testing.T) {
	sum := [32]byte{}
	for i := range sum {
		sum[i] = byte(i)
	}
	fp := formatDigest(sum)
	got, err := ParseFingerprint(fp)
	if err != nil {
		t.Fatalf("ParseFingerprint: %v", err)
	}
	if got != sum {
		t.Fatalf("round trip mismatch: %x != %x", got, sum)
	}
}
