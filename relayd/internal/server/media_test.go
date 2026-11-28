package server

import (
	"bytes"
	"context"
	"crypto/rand"
	"testing"
	"time"

	"atomnet/core/client"
	"atomnet/core/identity"
)

func TestRTPPassthrough(t *testing.T) {
	relay, fingerprint := newTestServer(t)

	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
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

	got := make(chan []byte, 4)
	b.OnRTP(func(_ identity.Contact, packet []byte) { got <- packet })

	sessA, err := a.OpenSession(ctx, idB.Contact("bob"))
	if err != nil {
		t.Fatalf("open session: %v", err)
	}

	packet := make([]byte, 172) // 12 byte RTP header + 160 byte payload
	if _, err := rand.Read(packet); err != nil {
		t.Fatalf("random packet: %v", err)
	}
	if err := a.SendRTP(sessA, packet); err != nil {
		t.Fatalf("send rtp: %v", err)
	}

	select {
	case received := <-got:
		if !bytes.Equal(received, packet) {
			t.Fatalf("RTP packet altered: got %d bytes", len(received))
		}
	case <-time.After(3 * time.Second):
		t.Fatal("RTP packet was not delivered")
	}

	oversize := make([]byte, client.MaxRTPPacket+1)
	if err := a.SendRTP(sessA, oversize); err == nil {
		t.Fatal("oversize RTP packet must be rejected")
	}
}
