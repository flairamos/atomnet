package wire

import (
	"testing"
)

func TestHeaderRoundTrip(t *testing.T) {
	h := Header{Ver: Version, Type: TypeData, Flags: 1, TTL: 2, ID: 0x0102030405060708, Seq: 42}
	buf := make([]byte, HeaderSize)
	h.MarshalTo(buf)

	got, err := ParseHeader(buf)
	if err != nil {
		t.Fatalf("parse: %v", err)
	}
	if got != h {
		t.Fatalf("got %+v want %+v", got, h)
	}
}

func TestBuildRejectsOversizePayload(t *testing.T) {
	payload := make([]byte, MaxPayload+1)
	if _, err := Build(TypeData, 1, 1, payload); err == nil {
		t.Fatal("expected oversize error")
	}
}

func TestParseHeaderRejectsShortPacket(t *testing.T) {
	if _, err := ParseHeader([]byte{1, 2, 3}); err == nil {
		t.Fatal("expected short packet error")
	}
}

func TestParseHeaderRejectsWrongVersion(t *testing.T) {
	buf := make([]byte, HeaderSize)
	Header{Ver: Version}.MarshalTo(buf)
	buf[0] = Version + 1
	if _, err := ParseHeader(buf); err == nil {
		t.Fatal("expected version error")
	}
}

func TestRegisterRoundTrip(t *testing.T) {
	r := &Register{TS: 1700000000}
	for i := range r.DeviceID {
		r.DeviceID[i] = byte(i)
	}
	for i := range r.EdPub {
		r.EdPub[i] = byte(i + 1)
	}
	for i := range r.XPub {
		r.XPub[i] = byte(i + 2)
	}
	for i := range r.Sig {
		r.Sig[i] = byte(i + 3)
	}

	parsed, err := ParseRegister(r.Marshal())
	if err != nil {
		t.Fatalf("parse: %v", err)
	}
	if parsed.DeviceID != r.DeviceID || parsed.EdPub != r.EdPub || parsed.XPub != r.XPub {
		t.Fatal("key material mismatch")
	}
	if parsed.TS != r.TS || parsed.Sig != r.Sig {
		t.Fatal("timestamp or signature mismatch")
	}
	if string(parsed.SignedData()) != string(r.SignedData()) {
		t.Fatal("signed data mismatch")
	}
}

func TestLookupRoundTrip(t *testing.T) {
	l := Lookup{Nonce: [8]byte{9, 8, 7, 6, 5, 4, 3, 2}}
	l.Target[0] = 0xAB

	parsed, err := ParseLookup(l.Marshal())
	if err != nil {
		t.Fatalf("parse: %v", err)
	}
	if parsed != l {
		t.Fatalf("got %+v want %+v", parsed, l)
	}
}

func TestOpenRoundTrip(t *testing.T) {
	o := Open{Body: []byte("handshake")}
	o.From[1] = 3
	o.Target[3] = 7
	o.EdPub[0] = 9
	o.Sig[0] = 11

	parsed, err := ParseOpen(o.Marshal())
	if err != nil {
		t.Fatalf("parse: %v", err)
	}
	if parsed.Target != o.Target || parsed.From != o.From || parsed.EdPub != o.EdPub {
		t.Fatal("open fields mismatch")
	}
	if parsed.Sig != o.Sig || string(parsed.Body) != string(o.Body) {
		t.Fatal("open body or signature mismatch")
	}
	if string(parsed.SignedData()) != string(o.SignedData()) {
		t.Fatal("open signed data mismatch")
	}
}

func TestPeerHelloRoundTrip(t *testing.T) {
	h := PeerHello{DeviceAddr: "relay.example.com:4433", PeerAddr: "relay.example.com:4434", Epoch: 7}

	parsed, err := ParsePeerHello(h.Marshal())
	if err != nil {
		t.Fatalf("parse: %v", err)
	}
	if parsed != h {
		t.Fatalf("got %+v want %+v", parsed, h)
	}
}

func TestPeerRefRoundTrip(t *testing.T) {
	r := PeerRef{DeviceAddr: "10.0.0.1:4433", PeerAddr: "10.0.0.1:4434", Hops: 1}
	r.ID[0] = 0xAB

	parsed, err := ParsePeerRef(r.Marshal())
	if err != nil {
		t.Fatalf("parse: %v", err)
	}
	if parsed != r {
		t.Fatalf("got %+v want %+v", parsed, r)
	}
}

func TestPeerAuthRoundTrip(t *testing.T) {
	a := PeerAuth{
		Cert:  []byte("certificate-der"),
		Nonce: [8]byte{1, 2, 3, 4, 5, 6, 7, 8},
		Sig:   []byte("signature"),
	}

	parsed, err := ParsePeerAuth(a.Marshal())
	if err != nil {
		t.Fatalf("parse: %v", err)
	}
	if string(parsed.Cert) != string(a.Cert) || parsed.Nonce != a.Nonce || string(parsed.Sig) != string(a.Sig) {
		t.Fatalf("got %+v want %+v", parsed, a)
	}
}

func TestPeerChallengeRoundTrip(t *testing.T) {
	c := PeerChallenge{Nonce: [8]byte{9, 8, 7, 6, 5, 4, 3, 2}}

	parsed, err := ParsePeerChallenge(c.Marshal())
	if err != nil {
		t.Fatalf("parse: %v", err)
	}
	if parsed != c {
		t.Fatalf("got %+v want %+v", parsed, c)
	}
}
