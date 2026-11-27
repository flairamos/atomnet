package identity

import (
	"crypto/ed25519"
	"encoding/json"
	"strings"
	"testing"

	"atomnet/internal/id"
)

func TestGenerateAndContactRoundTrip(t *testing.T) {
	ident, err := Generate()
	if err != nil {
		t.Fatalf("generate: %v", err)
	}

	contact := ident.Contact("alice")
	if contact.DeviceID != ident.DeviceID() {
		t.Fatal("contact device id mismatch")
	}
	if id.MustFromEd25519(ed25519.PublicKey(contact.EdPub[:])) != contact.DeviceID {
		t.Fatal("contact public key does not derive the device id")
	}

	encoded := contact.String()
	if !strings.HasPrefix(encoded, "atomnet:") {
		t.Fatalf("contact %q missing prefix", encoded)
	}

	parsed, err := ParseContact(encoded)
	if err != nil {
		t.Fatalf("parse contact: %v", err)
	}
	if parsed != contact {
		t.Fatalf("round trip mismatch: %+v vs %+v", parsed, contact)
	}
}

func TestContactRejectsTampering(t *testing.T) {
	ident, err := Generate()
	if err != nil {
		t.Fatalf("generate: %v", err)
	}
	encoded := ident.Contact("alice").String()

	last := encoded[len(encoded)-1]
	replacement := byte('A')
	if last == 'A' {
		replacement = 'B'
	}
	tampered := encoded[:len(encoded)-1] + string(replacement)

	if _, err := ParseContact(tampered); err == nil {
		t.Fatal("expected checksum error")
	}
}

func TestContactJSONRoundTrip(t *testing.T) {
	ident, err := Generate()
	if err != nil {
		t.Fatalf("generate: %v", err)
	}
	contact := ident.Contact("bob")

	data, err := json.Marshal(contact)
	if err != nil {
		t.Fatalf("marshal: %v", err)
	}
	var decoded Contact
	if err := json.Unmarshal(data, &decoded); err != nil {
		t.Fatalf("unmarshal: %v", err)
	}
	if decoded != contact {
		t.Fatalf("json round trip mismatch: %+v vs %+v", decoded, contact)
	}
}

func TestSaveLoad(t *testing.T) {
	ident, err := Generate()
	if err != nil {
		t.Fatalf("generate: %v", err)
	}

	path := t.TempDir() + "/identity.json"
	if err := ident.Save(path); err != nil {
		t.Fatalf("save: %v", err)
	}
	loaded, err := Load(path)
	if err != nil {
		t.Fatalf("load: %v", err)
	}
	if loaded.DeviceID() != ident.DeviceID() {
		t.Fatal("loaded identity has a different device id")
	}
	if loaded.XPublic() != ident.XPublic() {
		t.Fatal("loaded identity has a different x25519 key")
	}

	msg := []byte("sign me")
	if !ed25519.Verify(ed25519.PublicKey(loaded.EdPublic()), msg, loaded.Sign(msg)) {
		t.Fatal("loaded key cannot verify its own signature")
	}
}
