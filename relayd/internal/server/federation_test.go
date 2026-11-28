package server

import (
	"bytes"
	"context"
	"crypto/rand"
	"os"
	"path/filepath"
	"testing"
	"time"

	"atomnet/core/client"
	"atomnet/core/identity"
	"atomnet/relayd/internal/config"
)

func newFederatedRelays(t *testing.T) (r1, r2 *Server, fp1, fp2 string) {
	t.Helper()

	dir := t.TempDir()
	newRelay := func(name string) *Server {
		cfg := config.Default()
		cfg.Listen = "127.0.0.1:0"
		cfg.PeerListen = "127.0.0.1:0"
		cfg.CertFile = filepath.Join(dir, name+".crt")
		cfg.KeyFile = filepath.Join(dir, name+".key")
		cfg.Limits.MaxConnsPerIP = 64

		srv, err := New(cfg, testLogger())
		if err != nil {
			t.Fatalf("%s: New: %v", name, err)
		}
		if err := srv.Listen(); err != nil {
			t.Fatalf("%s: Listen: %v", name, err)
		}
		t.Cleanup(func() { _ = srv.Close() })
		return srv
	}

	r1 = newRelay("r1")
	r2 = newRelay("r2")

	if err := r1.SetPeers([]config.Peer{{
		Addr:        r2.PeerAddr().String(),
		DeviceAddr:  r2.Addr().String(),
		Fingerprint: r2.Fingerprint(),
	}}); err != nil {
		t.Fatalf("r1 peers: %v", err)
	}
	if err := r2.SetPeers([]config.Peer{{
		Addr:        r1.PeerAddr().String(),
		DeviceAddr:  r1.Addr().String(),
		Fingerprint: r1.Fingerprint(),
	}}); err != nil {
		t.Fatalf("r2 peers: %v", err)
	}

	go func() { _ = r1.Serve() }()
	go func() { _ = r2.Serve() }()

	deadline := time.Now().Add(5 * time.Second)
	for time.Now().Before(deadline) {
		if r1.PeerCount() == 1 && r2.PeerCount() == 1 {
			return r1, r2, r1.Fingerprint(), r2.Fingerprint()
		}
		time.Sleep(20 * time.Millisecond)
	}
	t.Fatalf("peers did not connect: r1=%d r2=%d", r1.PeerCount(), r2.PeerCount())
	return nil, nil, "", ""
}

func TestFederationText(t *testing.T) {
	r1, r2, fp1, fp2 := newFederatedRelays(t)

	ctx, cancel := context.WithTimeout(context.Background(), 20*time.Second)
	defer cancel()

	idA, err := identity.Generate()
	if err != nil {
		t.Fatalf("identity A: %v", err)
	}
	idB, err := identity.Generate()
	if err != nil {
		t.Fatalf("identity B: %v", err)
	}

	a, err := client.Dial(ctx, r1.Addr().String(), fp1, idA, testLogger())
	if err != nil {
		t.Fatalf("client A: %v", err)
	}
	defer func() { _ = a.Close() }()

	b, err := client.Dial(ctx, r2.Addr().String(), fp2, idB, testLogger())
	if err != nil {
		t.Fatalf("client B: %v", err)
	}
	defer func() { _ = b.Close() }()

	got := make(chan string, 4)
	b.OnMessage(func(_ identity.Contact, text string) { got <- text })

	sessA, err := a.OpenSession(ctx, idB.Contact("bob"))
	if err != nil {
		t.Fatalf("open session across relays: %v", err)
	}
	if err := a.SendText(sessA, "cross-relay hello"); err != nil {
		t.Fatalf("send: %v", err)
	}

	select {
	case msg := <-got:
		if msg != "cross-relay hello" {
			t.Fatalf("B received %q", msg)
		}
	case <-time.After(5 * time.Second):
		t.Fatal("B did not receive the cross-relay message")
	}

	sessB, ok := b.SessionFor(idA.DeviceID())
	if !ok {
		t.Fatal("B has no session with A")
	}
	reply := make(chan string, 1)
	a.OnMessage(func(_ identity.Contact, text string) { reply <- text })
	if err := b.SendText(sessB, "cross-relay reply"); err != nil {
		t.Fatalf("reply: %v", err)
	}
	select {
	case msg := <-reply:
		if msg != "cross-relay reply" {
			t.Fatalf("A received %q", msg)
		}
	case <-time.After(5 * time.Second):
		t.Fatal("A did not receive the cross-relay reply")
	}
}

func TestFederationFile(t *testing.T) {
	r1, r2, fp1, fp2 := newFederatedRelays(t)

	ctx, cancel := context.WithTimeout(context.Background(), 30*time.Second)
	defer cancel()

	idA, err := identity.Generate()
	if err != nil {
		t.Fatalf("identity A: %v", err)
	}
	idB, err := identity.Generate()
	if err != nil {
		t.Fatalf("identity B: %v", err)
	}

	a, err := client.Dial(ctx, r1.Addr().String(), fp1, idA, testLogger())
	if err != nil {
		t.Fatalf("client A: %v", err)
	}
	defer func() { _ = a.Close() }()

	b, err := client.Dial(ctx, r2.Addr().String(), fp2, idB, testLogger())
	if err != nil {
		t.Fatalf("client B: %v", err)
	}
	defer func() { _ = b.Close() }()

	sessA, err := a.OpenSession(ctx, idB.Contact("bob"))
	if err != nil {
		t.Fatalf("open session: %v", err)
	}
	sessB, ok := b.SessionFor(idA.DeviceID())
	if !ok {
		t.Fatal("B has no session with A")
	}

	payload := make([]byte, 64*1024)
	if _, err := rand.Read(payload); err != nil {
		t.Fatalf("random payload: %v", err)
	}
	src := filepath.Join(t.TempDir(), "payload.bin")
	if err := os.WriteFile(src, payload, 0o600); err != nil {
		t.Fatalf("write source: %v", err)
	}
	dst := filepath.Join(t.TempDir(), "received.bin")

	offers := make(chan client.FileOffer, 1)
	b.OnFileOffer(func(_ *client.Session, offer client.FileOffer) { offers <- offer })

	sendErr := make(chan error, 1)
	go func() {
		_, err := a.SendFile(ctx, sessA, src)
		sendErr <- err
	}()

	var offer client.FileOffer
	select {
	case offer = <-offers:
	case <-time.After(5 * time.Second):
		t.Fatal("B did not receive the file offer")
	}
	if offer.Size != int64(len(payload)) {
		t.Fatalf("offer size %d, want %d", offer.Size, len(payload))
	}

	if err := b.AcceptFile(ctx, sessB, offer, dst); err != nil {
		t.Fatalf("accept file: %v", err)
	}
	if err := <-sendErr; err != nil {
		t.Fatalf("send file: %v", err)
	}

	received, err := os.ReadFile(dst)
	if err != nil {
		t.Fatalf("read received: %v", err)
	}
	if !bytes.Equal(received, payload) {
		t.Fatal("received file differs from source")
	}
	_ = r1
	_ = r2
}
