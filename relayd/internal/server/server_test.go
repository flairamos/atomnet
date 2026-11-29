package server

import (
	"crypto/ed25519"
	"crypto/rand"
	"io"
	"log/slog"
	"net"
	"path/filepath"
	"testing"
	"time"

	"github.com/pion/dtls/v3"

	"atomnet/internal/certs"
	"atomnet/internal/id"
	"atomnet/internal/wire"
	"atomnet/relayd/internal/config"
)

type testDevice struct {
	edPub  ed25519.PublicKey
	edPriv ed25519.PrivateKey
	xPub   [32]byte
	id     [id.Size]byte
	conn   *dtls.Conn
}

func newTestServer(t *testing.T) (*Server, string) {
	t.Helper()

	dir := t.TempDir()
	cfg := config.Default()
	cfg.Listen = "127.0.0.1:0"
	cfg.PeerListen = "127.0.0.1:0"
	cfg.CertFile = filepath.Join(dir, "relay.crt")
	cfg.KeyFile = filepath.Join(dir, "relay.key")
	cfg.Limits.MaxConnsPerIP = 64

	srv, err := New(cfg, slog.New(slog.NewTextHandler(io.Discard, nil)))
	if err != nil {
		t.Fatalf("New: %v", err)
	}
	if err := srv.Listen(); err != nil {
		t.Fatalf("Listen: %v", err)
	}
	go func() { _ = srv.Serve() }()
	t.Cleanup(func() { _ = srv.Close() })

	return srv, srv.Fingerprint()
}

func dialClient(t *testing.T, srv *Server, fingerprint string) *dtls.Conn {
	t.Helper()

	raddr, err := net.ResolveUDPAddr("udp", srv.Addr().String())
	if err != nil {
		t.Fatalf("resolve: %v", err)
	}
	conn, err := dtls.Dial("udp", raddr, &dtls.Config{
		InsecureSkipVerify:    true,
		VerifyPeerCertificate: certs.VerifyPinned(fingerprint),
		MTU:                   wire.MaxPacket,
	})
	if err != nil {
		t.Fatalf("dtls dial: %v", err)
	}
	t.Cleanup(func() { _ = conn.Close() })
	return conn
}

func newDevice(t *testing.T, srv *Server, fingerprint string) *testDevice {
	t.Helper()

	edPub, edPriv, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatalf("generate key: %v", err)
	}
	devID, err := id.FromEd25519(edPub)
	if err != nil {
		t.Fatalf("derive id: %v", err)
	}

	d := &testDevice{
		edPub:  edPub,
		edPriv: edPriv,
		id:     devID,
		conn:   dialClient(t, srv, fingerprint),
	}
	if _, err := rand.Read(d.xPub[:]); err != nil {
		t.Fatalf("random x25519 key: %v", err)
	}
	return d
}

func (d *testDevice) register(t *testing.T) {
	t.Helper()

	reg := wire.Register{
		DeviceID: d.id,
		TS:       time.Now().Unix(),
	}
	copy(reg.EdPub[:], d.edPub)
	reg.XPub = d.xPub
	copy(reg.Sig[:], ed25519.Sign(d.edPriv, reg.SignedData()))

	send(t, d.conn, wire.TypeRegister, 0, reg.Marshal())
	h, _ := recv(t, d.conn)
	if h.Type != wire.TypeRegistered {
		t.Fatalf("register: got %s, want REGISTERED", h.Type)
	}
}

func send(t *testing.T, c *dtls.Conn, typ wire.Type, routeID uint64, payload []byte) {
	t.Helper()

	pkt, err := wire.Build(typ, routeID, 0, payload)
	if err != nil {
		t.Fatalf("build %s: %v", typ, err)
	}
	if err := c.SetWriteDeadline(time.Now().Add(2 * time.Second)); err != nil {
		t.Fatalf("set write deadline: %v", err)
	}
	if _, err := c.Write(pkt); err != nil {
		t.Fatalf("write %s: %v", typ, err)
	}
}

func recv(t *testing.T, c *dtls.Conn) (wire.Header, []byte) {
	t.Helper()

	if err := c.SetReadDeadline(time.Now().Add(3 * time.Second)); err != nil {
		t.Fatalf("set read deadline: %v", err)
	}
	buf := make([]byte, wire.MaxPacket)
	n, err := c.Read(buf)
	if err != nil {
		t.Fatalf("read: %v", err)
	}
	h, err := wire.ParseHeader(buf[:n])
	if err != nil {
		t.Fatalf("parse header: %v", err)
	}
	return h, wire.Payload(buf[:n])
}

func TestRegisterAndLookup(t *testing.T) {
	srv, fp := newTestServer(t)

	a := newDevice(t, srv, fp)
	a.register(t)
	b := newDevice(t, srv, fp)
	b.register(t)

	nonce := [8]byte{1, 2, 3, 4, 5, 6, 7, 8}
	send(t, a.conn, wire.TypeLookup, 100, wire.Lookup{Target: b.id, Nonce: nonce}.Marshal())

	h, payload := recv(t, a.conn)
	if h.Type != wire.TypeFound {
		t.Fatalf("lookup online: got %s, want FOUND", h.Type)
	}
	found, err := wire.ParseFound(payload)
	if err != nil {
		t.Fatalf("parse found: %v", err)
	}
	if found.Target != b.id || found.Nonce != nonce {
		t.Fatalf("found mismatch: %+v", found)
	}

	var unknown [id.Size]byte
	unknown[0] = 0xAA
	send(t, a.conn, wire.TypeLookup, 101, wire.Lookup{Target: unknown, Nonce: nonce}.Marshal())

	h, payload = recv(t, a.conn)
	if h.Type != wire.TypeNotFound {
		t.Fatalf("lookup offline: got %s, want NOT_FOUND", h.Type)
	}
	nf, err := wire.ParseNotFound(payload)
	if err != nil {
		t.Fatalf("parse not found: %v", err)
	}
	if nf.Target != unknown {
		t.Fatalf("not found target mismatch")
	}
}

func TestInvalidRegisterIsRejected(t *testing.T) {
	srv, fp := newTestServer(t)

	d := newDevice(t, srv, fp)

	reg := wire.Register{DeviceID: d.id, TS: time.Now().Unix()}
	copy(reg.EdPub[:], d.edPub)
	reg.XPub = d.xPub
	// Signature deliberately not set.

	send(t, d.conn, wire.TypeRegister, 0, reg.Marshal())

	if err := d.conn.SetReadDeadline(time.Now().Add(2 * time.Second)); err != nil {
		t.Fatalf("set deadline: %v", err)
	}
	buf := make([]byte, wire.MaxPacket)
	if _, err := d.conn.Read(buf); err == nil {
		t.Fatal("expected the relay to close the connection or time out")
	}
}

func TestOpenAndDataForwarding(t *testing.T) {
	srv, fp := newTestServer(t)

	a := newDevice(t, srv, fp)
	a.register(t)
	b := newDevice(t, srv, fp)
	b.register(t)

	const routeID = 0x1234_5678_9abc_def0
	openBody := []byte("noise-handshake-1")
	send(t, a.conn, wire.TypeOpen, routeID, wire.Open{Target: b.id, Body: openBody}.Marshal())

	h, payload := recv(t, b.conn)
	if h.Type != wire.TypeOpen {
		t.Fatalf("b: got %s, want OPEN", h.Type)
	}
	open, err := wire.ParseOpen(payload)
	if err != nil {
		t.Fatalf("parse open: %v", err)
	}
	if open.Target != b.id || string(open.Body) != string(openBody) {
		t.Fatalf("open payload mismatch: target=%x body=%q", open.Target, open.Body)
	}

	send(t, b.conn, wire.TypeOpenAck, routeID, []byte("noise-handshake-2"))

	h, payload = recv(t, a.conn)
	if h.Type != wire.TypeOpenAck || string(payload) != "noise-handshake-2" {
		t.Fatalf("a: got %s payload %q", h.Type, payload)
	}

	send(t, a.conn, wire.TypeData, routeID, []byte("ciphertext"))

	h, payload = recv(t, b.conn)
	if h.Type != wire.TypeData || string(payload) != "ciphertext" {
		t.Fatalf("b: got %s payload %q", h.Type, payload)
	}
	if h.ID != routeID {
		t.Fatalf("b: route id %x, want %x", h.ID, routeID)
	}
}

func TestUnregisteredClientCannotOpen(t *testing.T) {
	srv, fp := newTestServer(t)

	a := newDevice(t, srv, fp) // not registered
	b := newDevice(t, srv, fp)
	b.register(t)

	send(t, a.conn, wire.TypeOpen, 7, wire.Open{Target: b.id, Body: []byte("x")}.Marshal())

	if err := b.conn.SetReadDeadline(time.Now().Add(500 * time.Millisecond)); err != nil {
		t.Fatalf("set deadline: %v", err)
	}
	buf := make([]byte, wire.MaxPacket)
	if _, err := b.conn.Read(buf); err == nil {
		t.Fatal("unregistered client must not be able to forward")
	}
}

func TestPinnedFingerprintMismatch(t *testing.T) {
	srv, _ := newTestServer(t)

	raddr, err := net.ResolveUDPAddr("udp", srv.Addr().String())
	if err != nil {
		t.Fatalf("resolve: %v", err)
	}
	conn, err := dtls.Dial("udp", raddr, &dtls.Config{
		InsecureSkipVerify:    true,
		VerifyPeerCertificate: certs.VerifyPinned("00:00:00:00"),
		MTU:                   wire.MaxPacket,
	})
	if err != nil {
		return
	}
	defer func() { _ = conn.Close() }()

	// pion/dtls performs the handshake lazily on the first read or write.
	if err := conn.Handshake(); err == nil {
		t.Fatal("expected handshake to fail with a wrong pinned fingerprint")
	}
}
