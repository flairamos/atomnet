// Package identity manages a device's long term key material and the contact
// cards used to exchange it.
//
// A device has an Ed25519 key (signing, identity) and an X25519 key (Noise
// handshakes). The device id is derived from the Ed25519 public key, so a
// contact card is self certifying.
package identity

import (
	"crypto/ecdh"
	"crypto/ed25519"
	"crypto/rand"
	"crypto/sha256"
	"encoding/base32"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"unicode"

	"atomnet/internal/id"
)

// MaxNameLen bounds the display name carried in a contact card.
const MaxNameLen = 64

var (
	b32 = base32.StdEncoding.WithPadding(base32.NoPadding)

	// ErrBadContact is returned for malformed contact strings.
	ErrBadContact = errors.New("identity: malformed contact")
)

// Identity is a device's private key material.
type Identity struct {
	edPriv ed25519.PrivateKey
	xPriv  [32]byte
}

// Generate creates a fresh identity.
func Generate() (*Identity, error) {
	_, edPriv, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		return nil, fmt.Errorf("identity: generate ed25519: %w", err)
	}
	key, err := ecdh.X25519().GenerateKey(rand.Reader)
	if err != nil {
		return nil, fmt.Errorf("identity: generate x25519: %w", err)
	}
	i := &Identity{edPriv: edPriv}
	copy(i.xPriv[:], key.Bytes())
	return i, nil
}

// DeviceID returns the device identifier derived from the Ed25519 public key.
func (i *Identity) DeviceID() [id.Size]byte {
	return id.MustFromEd25519(i.EdPublic())
}

// DeviceIDString returns the encoded, human readable device id.
func (i *Identity) DeviceIDString() string {
	return id.Encode(i.DeviceID())
}

// EdPublic returns the Ed25519 public key.
func (i *Identity) EdPublic() ed25519.PublicKey {
	pub, ok := i.edPriv.Public().(ed25519.PublicKey)
	if !ok {
		panic("identity: unexpected public key type")
	}
	return pub
}

// EdPrivate returns the Ed25519 private key.
func (i *Identity) EdPrivate() ed25519.PrivateKey { return i.edPriv }

// XPublic returns the X25519 public key.
func (i *Identity) XPublic() [32]byte {
	key, err := ecdh.X25519().NewPrivateKey(i.xPriv[:])
	if err != nil {
		panic("identity: invalid x25519 key: " + err.Error())
	}
	var out [32]byte
	copy(out[:], key.PublicKey().Bytes())
	return out
}

// XPrivate returns the X25519 private key.
func (i *Identity) XPrivate() [32]byte { return i.xPriv }

// Sign signs msg with the Ed25519 key.
func (i *Identity) Sign(msg []byte) []byte { return ed25519.Sign(i.edPriv, msg) }

// Contact builds a contact card for this identity.
func (i *Identity) Contact(name string) Contact {
	return Contact{
		DeviceID: i.DeviceID(),
		EdPub:    [32]byte(i.EdPublic()),
		XPub:     i.XPublic(),
		Name:     name,
	}
}

type storedIdentity struct {
	Ed25519Private string `json:"ed25519_private"`
	X25519Private  string `json:"x25519_private"`
}

// Save writes the identity as JSON with 0600 permissions.
func (i *Identity) Save(path string) error {
	doc := storedIdentity{
		Ed25519Private: base64.StdEncoding.EncodeToString(i.edPriv),
		X25519Private:  base64.StdEncoding.EncodeToString(i.xPriv[:]),
	}
	data, err := json.MarshalIndent(doc, "", "  ")
	if err != nil {
		return fmt.Errorf("identity: marshal: %w", err)
	}
	if dir := filepath.Dir(path); dir != "" && dir != "." {
		if err := os.MkdirAll(dir, 0o700); err != nil {
			return fmt.Errorf("identity: create directory: %w", err)
		}
	}
	if err := os.WriteFile(path, data, 0o600); err != nil {
		return fmt.Errorf("identity: write %s: %w", path, err)
	}
	return nil
}

// Load reads an identity written by Save.
func Load(path string) (*Identity, error) {
	data, err := os.ReadFile(path)
	if err != nil {
		return nil, err
	}
	var doc storedIdentity
	if err := json.Unmarshal(data, &doc); err != nil {
		return nil, fmt.Errorf("identity: parse %s: %w", path, err)
	}
	edPriv, err := base64.StdEncoding.DecodeString(doc.Ed25519Private)
	if err != nil || len(edPriv) != ed25519.PrivateKeySize {
		return nil, errors.New("identity: invalid ed25519 private key")
	}
	xPriv, err := base64.StdEncoding.DecodeString(doc.X25519Private)
	if err != nil || len(xPriv) != 32 {
		return nil, errors.New("identity: invalid x25519 private key")
	}
	i := &Identity{edPriv: ed25519.PrivateKey(edPriv)}
	copy(i.xPriv[:], xPriv)
	return i, nil
}

// Contact is a shareable description of a peer.
type Contact struct {
	DeviceID [id.Size]byte
	EdPub    [32]byte
	XPub     [32]byte
	Name     string
}

// ID returns the encoded device id.
func (c Contact) ID() string { return id.Encode(c.DeviceID) }

const contactVersion = 1

func (c Contact) payload() []byte {
	name := c.Name
	if len(name) > MaxNameLen {
		name = name[:MaxNameLen]
	}
	b := make([]byte, 0, 1+id.Size+32+32+1+len(name))
	b = append(b, contactVersion)
	b = append(b, c.DeviceID[:]...)
	b = append(b, c.EdPub[:]...)
	b = append(b, c.XPub[:]...)
	b = append(b, byte(len(name)))
	return append(b, name...)
}

// String renders the contact card as atomnet:<base32>#checksum.
func (c Contact) String() string {
	payload := c.payload()
	sum := sha256.Sum256(payload)
	checksum := b32.EncodeToString(sum[:3])[:4]
	return "atomnet:" + b32.EncodeToString(payload) + checksum
}

// ParseContact decodes a card produced by String.
func ParseContact(s string) (Contact, error) {
	var zero Contact

	trimmed := strings.TrimSpace(s)
	if len(trimmed) < len("atomnet:") || !strings.EqualFold(trimmed[:len("atomnet:")], "atomnet:") {
		return zero, fmt.Errorf("%w: missing atomnet: prefix", ErrBadContact)
	}
	body := strings.Map(func(r rune) rune {
		switch r {
		case '-', ' ', ':', '\t', '\n', '\r':
			return -1
		}
		return unicode.ToUpper(r)
	}, trimmed[len("atomnet:"):])

	if len(body) < 5 {
		return zero, ErrBadContact
	}
	encoded, checksum := body[:len(body)-4], body[len(body)-4:]

	raw, err := b32.DecodeString(encoded)
	if err != nil {
		return zero, fmt.Errorf("%w: %v", ErrBadContact, err)
	}
	sum := sha256.Sum256(raw)
	if b32.EncodeToString(sum[:3])[:4] != checksum {
		return zero, fmt.Errorf("%w: checksum mismatch", ErrBadContact)
	}
	if len(raw) < 1+id.Size+32+32+1 || raw[0] != contactVersion {
		return zero, ErrBadContact
	}

	c := Contact{}
	off := 1
	off += copy(c.DeviceID[:], raw[off:])
	off += copy(c.EdPub[:], raw[off:])
	off += copy(c.XPub[:], raw[off:])
	nameLen := int(raw[off])
	off++
	if len(raw) < off+nameLen {
		return zero, ErrBadContact
	}
	c.Name = string(raw[off : off+nameLen])

	derived := id.MustFromEd25519(ed25519.PublicKey(c.EdPub[:]))
	if derived != c.DeviceID {
		return zero, fmt.Errorf("%w: device id does not match public key", ErrBadContact)
	}
	return c, nil
}

type storedContact struct {
	DeviceID string `json:"device_id"`
	EdPub    string `json:"ed25519_public"`
	XPub     string `json:"x25519_public"`
	Name     string `json:"name"`
}

// MarshalJSON encodes the contact with base64 keys.
func (c Contact) MarshalJSON() ([]byte, error) {
	return json.Marshal(storedContact{
		DeviceID: id.Encode(c.DeviceID),
		EdPub:    base64.StdEncoding.EncodeToString(c.EdPub[:]),
		XPub:     base64.StdEncoding.EncodeToString(c.XPub[:]),
		Name:     c.Name,
	})
}

// UnmarshalJSON decodes a contact written by MarshalJSON.
func (c *Contact) UnmarshalJSON(data []byte) error {
	var doc storedContact
	if err := json.Unmarshal(data, &doc); err != nil {
		return err
	}
	dev, err := id.Decode(doc.DeviceID)
	if err != nil {
		return fmt.Errorf("identity: contact device id: %w", err)
	}
	ed, err := base64.StdEncoding.DecodeString(doc.EdPub)
	if err != nil || len(ed) != 32 {
		return errors.New("identity: contact ed25519 key")
	}
	x, err := base64.StdEncoding.DecodeString(doc.XPub)
	if err != nil || len(x) != 32 {
		return errors.New("identity: contact x25519 key")
	}
	c.DeviceID = dev
	copy(c.EdPub[:], ed)
	copy(c.XPub[:], x)
	c.Name = doc.Name
	return nil
}
