package server

import (
	"context"
	"io"
	"log/slog"
	"testing"
	"time"

	"atomnet/core/client"
	"atomnet/core/identity"
)

func testLogger() *slog.Logger {
	return slog.New(slog.NewTextHandler(io.Discard, nil))
}

func TestClientEndToEndText(t *testing.T) {
	relay, fingerprint := newTestServer(t)

	ctx, cancel := context.WithTimeout(context.Background(), 15*time.Second)
	defer cancel()

	idA, err := identity.Generate()
	if err != nil {
		t.Fatalf("identity A: %v", err)
	}
	idB, err := identity.Generate()
	if err != nil {
		t.Fatalf("identity B: %v", err)
	}

	a, err := client.Dial(ctx, relay.Addr().String(), fingerprint, idA, testLogger())
	if err != nil {
		t.Fatalf("client A: %v", err)
	}
	defer func() { _ = a.Close() }()

	b, err := client.Dial(ctx, relay.Addr().String(), fingerprint, idB, testLogger())
	if err != nil {
		t.Fatalf("client B: %v", err)
	}
	defer func() { _ = b.Close() }()

	gotA := make(chan string, 4)
	gotB := make(chan string, 4)
	a.OnMessage(func(_ identity.Contact, text string) { gotA <- text })
	b.OnMessage(func(_ identity.Contact, text string) { gotB <- text })

	online, err := a.Lookup(ctx, idB.DeviceID())
	if err != nil {
		t.Fatalf("lookup: %v", err)
	}
	if !online {
		t.Fatal("B should be online")
	}

	sessA, err := a.OpenSession(ctx, idB.Contact("bob"))
	if err != nil {
		t.Fatalf("open session: %v", err)
	}
	if err := a.SendText(sessA, "hello bob"); err != nil {
		t.Fatalf("send: %v", err)
	}

	select {
	case got := <-gotB:
		if got != "hello bob" {
			t.Fatalf("B received %q", got)
		}
	case <-time.After(3 * time.Second):
		t.Fatal("B did not receive the message")
	}

	// The responder must have a session too, and the opposite direction must work.
	sessB, ok := b.SessionFor(idA.DeviceID())
	if !ok {
		t.Fatal("B has no session with A")
	}
	if err := b.SendText(sessB, "hello alice"); err != nil {
		t.Fatalf("reply: %v", err)
	}

	select {
	case got := <-gotA:
		if got != "hello alice" {
			t.Fatalf("A received %q", got)
		}
	case <-time.After(3 * time.Second):
		t.Fatal("A did not receive the reply")
	}
}

func TestClientLookupOfflinePeer(t *testing.T) {
	relay, fingerprint := newTestServer(t)

	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer cancel()

	idA, err := identity.Generate()
	if err != nil {
		t.Fatalf("identity: %v", err)
	}

	a, err := client.Dial(ctx, relay.Addr().String(), fingerprint, idA, testLogger())
	if err != nil {
		t.Fatalf("client: %v", err)
	}
	defer func() { _ = a.Close() }()

	var unknown [16]byte
	unknown[0] = 0x42

	online, err := a.Lookup(ctx, unknown)
	if err != nil {
		t.Fatalf("lookup: %v", err)
	}
	if online {
		t.Fatal("unknown device must not be reported online")
	}
}
