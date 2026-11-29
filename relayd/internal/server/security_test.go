package server

import (
	"crypto/ed25519"
	"crypto/rand"
	"net"
	"path/filepath"
	"testing"
	"time"

	"github.com/pion/dtls/v3"

	"atomnet/internal/certs"
	"atomnet/internal/id"
	"atomnet/internal/wire"
	"atomnet/relayd/internal/config"
	"atomnet/relayd/internal/route"
)

// newBareServer builds a server without listeners; useful for calling the
// routing/authentication methods directly.
func newBareServer(t *testing.T) *Server {
	t.Helper()

	dir := t.TempDir()
	cfg := config.Default()
	cfg.Listen = "127.0.0.1:0"
	cfg.PeerListen = "127.0.0.1:0"
	cfg.CertFile = filepath.Join(dir, "relay.crt")
	cfg.KeyFile = filepath.Join(dir, "relay.key")

	srv, err := New(cfg, testLogger())
	if err != nil {
		t.Fatalf("New: %v", err)
	}
	t.Cleanup(func() { _ = srv.Close() })
	return srv
}

func dialPeerClient(t *testing.T, srv *Server) *dtls.Conn {
	t.Helper()

	raddr, err := net.ResolveUDPAddr("udp", srv.PeerAddr().String())
	if err != nil {
		t.Fatalf("resolve peer: %v", err)
	}
	conn, err := dtls.Dial("udp", raddr, &dtls.Config{
		InsecureSkipVerify:    true,
		VerifyPeerCertificate: certs.VerifyPinned(srv.Fingerprint()),
		MTU:                   wire.MaxPacket,
	})
	if err != nil {
		t.Fatalf("dtls dial peer: %v", err)
	}
	t.Cleanup(func() { _ = conn.Close() })
	return conn
}

func readPeerChallenge(t *testing.T, c *dtls.Conn) wire.PeerChallenge {
	t.Helper()

	if err := c.SetReadDeadline(time.Now().Add(3 * time.Second)); err != nil {
		t.Fatalf("set read deadline: %v", err)
	}
	buf := make([]byte, wire.MaxPacket)
	n, err := c.Read(buf)
	if err != nil {
		t.Fatalf("read challenge: %v", err)
	}
	h, err := wire.ParseHeader(buf[:n])
	if err != nil {
		t.Fatalf("parse challenge header: %v", err)
	}
	if h.Type != wire.TypePeerChallenge {
		t.Fatalf("got %s, want PEER_CHALLENGE", h.Type)
	}
	challenge, err := wire.ParsePeerChallenge(wire.Payload(buf[:n]))
	if err != nil {
		t.Fatalf("parse challenge: %v", err)
	}
	return challenge
}

// TestPeerAuthRejectsWrongNonce is the regression test for a replayed
// PEER_AUTH: a captured signature over some nonce must not authenticate a
// connection whose challenge was a different nonce.
func TestPeerAuthRejectsWrongNonce(t *testing.T) {
	srv, _ := newTestServer(t)

	peerCert, _, _, peerFP, err := certs.Generate("captured-peer")
	if err != nil {
		t.Fatalf("generate peer certificate: %v", err)
	}
	if err := srv.SetPeers([]config.Peer{{
		Addr:        "127.0.0.1:1",
		Fingerprint: peerFP,
	}}); err != nil {
		t.Fatalf("SetPeers: %v", err)
	}

	conn := dialPeerClient(t, srv)
	challenge := readPeerChallenge(t, conn)

	// A signature the peer certificate really produced, but for a different
	// nonce than the one this connection was challenged with.
	stolen := challenge.Nonce
	stolen[0] ^= 0xFF
	peerID, err := certs.ParseFingerprint(peerFP)
	if err != nil {
		t.Fatalf("parse peer fingerprint: %v", err)
	}
	sig, err := certs.Sign(peerCert, authMessage(stolen, peerID, srv.fpBytes))
	if err != nil {
		t.Fatalf("sign stolen nonce: %v", err)
	}
	send(t, conn, wire.TypePeerAuth, 0, wire.PeerAuth{
		Cert:  peerCert.Certificate[0],
		Nonce: stolen,
		Sig:   sig,
	}.Marshal())

	if err := conn.SetReadDeadline(time.Now().Add(3 * time.Second)); err != nil {
		t.Fatalf("set read deadline: %v", err)
	}
	buf := make([]byte, wire.MaxPacket)
	for {
		n, err := conn.Read(buf)
		if err != nil {
			break
		}
		h, perr := wire.ParseHeader(buf[:n])
		if perr != nil {
			continue
		}
		t.Fatalf("relay accepted replayed PEER_AUTH and sent %s", h.Type)
	}
	if got := srv.PeerCount(); got != 0 {
		t.Fatalf("PeerCount = %d after replayed PEER_AUTH, want 0", got)
	}
}

// TestPeerAuthBindsAcceptor covers the cross-relay oracle: a valid signature
// for this nonce, but bound to a different accepting relay, must be rejected.
func TestPeerAuthBindsAcceptor(t *testing.T) {
	srv, _ := newTestServer(t)

	peerCert, _, _, peerFP, err := certs.Generate("oracle-peer")
	if err != nil {
		t.Fatalf("generate peer certificate: %v", err)
	}
	if err := srv.SetPeers([]config.Peer{{
		Addr:        "127.0.0.1:1",
		Fingerprint: peerFP,
	}}); err != nil {
		t.Fatalf("SetPeers: %v", err)
	}

	conn := dialPeerClient(t, srv)
	challenge := readPeerChallenge(t, conn)

	peerID, err := certs.ParseFingerprint(peerFP)
	if err != nil {
		t.Fatalf("parse peer fingerprint: %v", err)
	}
	var otherRelay [32]byte
	otherRelay[0] = 0xAA
	sig, err := certs.Sign(peerCert, authMessage(challenge.Nonce, peerID, otherRelay))
	if err != nil {
		t.Fatalf("sign for another relay: %v", err)
	}
	send(t, conn, wire.TypePeerAuth, 0, wire.PeerAuth{
		Cert:  peerCert.Certificate[0],
		Nonce: challenge.Nonce,
		Sig:   sig,
	}.Marshal())

	if err := conn.SetReadDeadline(time.Now().Add(3 * time.Second)); err != nil {
		t.Fatalf("set read deadline: %v", err)
	}
	buf := make([]byte, wire.MaxPacket)
	for {
		n, err := conn.Read(buf)
		if err != nil {
			break
		}
		h, perr := wire.ParseHeader(buf[:n])
		if perr != nil {
			continue
		}
		t.Fatalf("relay accepted a signature bound to another relay and sent %s", h.Type)
	}
	if got := srv.PeerCount(); got != 0 {
		t.Fatalf("PeerCount = %d after cross-relay replay, want 0", got)
	}
}

// TestInboundPeerChallengeNotSigned makes sure the public peer port cannot be
// used as a signing oracle for arbitrary nonces.
func TestInboundPeerChallengeNotSigned(t *testing.T) {
	srv, _ := newTestServer(t)

	conn := dialPeerClient(t, srv)
	_ = readPeerChallenge(t, conn) // consume the relay's own challenge

	var nonce [8]byte
	if _, err := rand.Read(nonce[:]); err != nil {
		t.Fatalf("random nonce: %v", err)
	}
	send(t, conn, wire.TypePeerChallenge, 0, wire.PeerChallenge{Nonce: nonce}.Marshal())

	if err := conn.SetReadDeadline(time.Now().Add(500 * time.Millisecond)); err != nil {
		t.Fatalf("set read deadline: %v", err)
	}
	buf := make([]byte, wire.MaxPacket)
	if n, err := conn.Read(buf); err == nil {
		h, _ := wire.ParseHeader(buf[:n])
		t.Fatalf("inbound challenge was answered with %s", h.Type)
	}
}

// TestRegisterRejectsIdentityChange covers a single DTLS connection trying to
// bind several device identities to itself.
func TestRegisterRejectsIdentityChange(t *testing.T) {
	srv, fp := newTestServer(t)

	a := newDevice(t, srv, fp)
	a.register(t)

	b := newDevice(t, srv, fp) // only used for its keys
	reg := wire.Register{DeviceID: b.id, TS: time.Now().Unix()}
	copy(reg.EdPub[:], b.edPub)
	reg.XPub = b.xPub
	copy(reg.Sig[:], ed25519.Sign(b.edPriv, reg.SignedData()))

	send(t, a.conn, wire.TypeRegister, 0, reg.Marshal())

	if err := a.conn.SetReadDeadline(time.Now().Add(2 * time.Second)); err != nil {
		t.Fatalf("set read deadline: %v", err)
	}
	buf := make([]byte, wire.MaxPacket)
	if n, err := a.conn.Read(buf); err == nil {
		h, _ := wire.ParseHeader(buf[:n])
		t.Fatalf("identity change was accepted, got %s", h.Type)
	}
	if _, ok := srv.reg.Get(b.id); ok {
		t.Fatal("second identity must not be registered")
	}
}

// TestRegistryEntryRemovedOnDisconnect checks that a closed device stops being
// advertised immediately instead of lingering for the registration TTL.
func TestRegistryEntryRemovedOnDisconnect(t *testing.T) {
	srv, fp := newTestServer(t)

	d := newDevice(t, srv, fp)
	d.register(t)
	if _, ok := srv.reg.Get(d.id); !ok {
		t.Fatal("device should be registered")
	}

	_ = d.conn.Close()

	deadline := time.Now().Add(2 * time.Second)
	for time.Now().Before(deadline) {
		if _, ok := srv.reg.Get(d.id); !ok {
			return
		}
		time.Sleep(10 * time.Millisecond)
	}
	t.Fatal("registration still present after disconnect")
}

// TestKeepaliveRestoresCollectedRegistration covers a device whose entry was
// collected between keepalives while its DTLS connection stayed alive.
func TestKeepaliveRestoresCollectedRegistration(t *testing.T) {
	srv, fp := newTestServer(t)

	d := newDevice(t, srv, fp)
	d.register(t)

	entry, ok := srv.reg.Get(d.id)
	if !ok {
		t.Fatal("device should be registered")
	}
	srv.reg.Remove(d.id, entry.Conn)
	if _, ok := srv.reg.Get(d.id); ok {
		t.Fatal("test setup: entry was not removed")
	}

	send(t, d.conn, wire.TypeKeepalive, 0, nil)

	deadline := time.Now().Add(2 * time.Second)
	for time.Now().Before(deadline) {
		if _, ok := srv.reg.Get(d.id); ok {
			return
		}
		time.Sleep(10 * time.Millisecond)
	}
	t.Fatal("keepalive did not restore the registration")
}

// TestLookupReplyValidation ensures a forged FOUND without the exact target and
// nonce neither installs a route nor consumes the pending query.
func TestLookupReplyValidation(t *testing.T) {
	srv := newBareServer(t)

	upstream := route.DeviceSide([id.Size]byte{0x01})
	peer := &peerConn{id: [32]byte{0x02}}
	peer.verified.Store(true)
	from := route.PeerSide(peer.id)
	target := [id.Size]byte{0x03}
	nonce := [8]byte{1, 2, 3, 4, 5, 6, 7, 8}
	const routeID = 0x1122_3344_5566_7788

	lookup := wire.Lookup{Target: target, Nonce: nonce}
	if !srv.addPending(routeID, upstream, lookup, []*peerConn{peer}) {
		t.Fatal("addPending failed")
	}
	h := wire.Header{ID: routeID, Seq: 7}

	unrelated := &peerConn{id: [32]byte{0x0A}}
	unrelated.verified.Store(true)
	srv.handleLookupReply(route.PeerSide(unrelated.id), h,
		wire.Found{Target: target, Nonce: nonce}.Marshal(), true)
	if srv.routes.Len() != 0 {
		t.Fatal("FOUND from a peer that was not queried installed a route")
	}

	wrong := wire.Found{
		Target: target,
		Nonce:  [8]byte{9, 9, 9, 9, 9, 9, 9, 9},
	}
	srv.handleLookupReply(from, h, wrong.Marshal(), true)
	if srv.routes.Len() != 0 {
		t.Fatal("forged FOUND installed a route")
	}
	srv.peerMu.Lock()
	_, pending := srv.pending[routeID]
	srv.peerMu.Unlock()
	if !pending {
		t.Fatal("forged FOUND consumed the pending query")
	}

	good := wire.Found{Target: target, Nonce: nonce}
	srv.handleLookupReply(from, h, good.Marshal(), true)
	if srv.routes.Len() != 1 {
		t.Fatal("valid FOUND did not install a route")
	}
	srv.peerMu.Lock()
	_, pending = srv.pending[routeID]
	srv.peerMu.Unlock()
	if pending {
		t.Fatal("valid FOUND left the pending query behind")
	}
	if to, ok := srv.routes.Other(routeID, upstream); !ok || to != from {
		t.Fatalf("route points to %+v, want %+v", to, from)
	}
}

// TestLookupWaitsForAllNegativeReplies makes sure one fast peer that does not
// know the target cannot mask a slower peer that does.
func TestLookupWaitsForAllNegativeReplies(t *testing.T) {
	srv := newBareServer(t)

	upstream := route.DeviceSide([id.Size]byte{0x01})
	p1 := &peerConn{id: [32]byte{0x11}}
	p2 := &peerConn{id: [32]byte{0x12}}
	p1.verified.Store(true)
	p2.verified.Store(true)

	target := [id.Size]byte{0x03}
	nonce := [8]byte{1, 2, 3, 4, 5, 6, 7, 8}
	const routeID = 0x9988_7766_5544_3322
	lookup := wire.Lookup{Target: target, Nonce: nonce}
	if !srv.addPending(routeID, upstream, lookup, []*peerConn{p1, p2}) {
		t.Fatal("addPending failed")
	}
	h := wire.Header{ID: routeID, Seq: 1}
	nf := wire.NotFound{Target: target, Nonce: nonce}.Marshal()

	srv.handleLookupReply(route.PeerSide(p1.id), h, nf, false)
	srv.peerMu.Lock()
	_, pending := srv.pending[routeID]
	srv.peerMu.Unlock()
	if !pending {
		t.Fatal("first NOT_FOUND finished a lookup that was sent to two peers")
	}

	srv.handleLookupReply(route.PeerSide(p2.id), h, nf, false)
	srv.peerMu.Lock()
	_, pending = srv.pending[routeID]
	srv.peerMu.Unlock()
	if pending {
		t.Fatal("lookup stayed pending after every peer answered")
	}
}

func TestLookupTTLIsClamped(t *testing.T) {
	for _, tc := range []struct {
		in, want uint8
	}{
		{0, 0},
		{1, 1},
		{2, 1},
		{255, 1},
	} {
		if got := clampLookupTTL(tc.in); got != tc.want {
			t.Fatalf("clampLookupTTL(%d) = %d, want %d", tc.in, got, tc.want)
		}
	}
}

// TestRejectRemovesRoute verifies the documented REJECT behaviour and that an
// unrelated sender cannot delete a route.
func TestRejectRemovesRoute(t *testing.T) {
	srv := newBareServer(t)

	a := route.DeviceSide([id.Size]byte{0x01})
	b := route.DeviceSide([id.Size]byte{0x02})
	other := route.DeviceSide([id.Size]byte{0x03})
	const routeID = 0xAABB

	if !srv.routes.Install(routeID, a, b) {
		t.Fatal("install route")
	}
	reject, err := wire.Build(wire.TypeReject, routeID, 0, wire.Reject{Reason: 1}.Marshal())
	if err != nil {
		t.Fatalf("build reject: %v", err)
	}
	srv.handleReject(other, routeID, reject)
	if srv.routes.Len() != 1 {
		t.Fatal("an unrelated sender removed a route")
	}
	srv.handleReject(a, routeID, reject)
	if srv.routes.Len() != 0 {
		t.Fatal("REJECT did not remove the route")
	}
}
