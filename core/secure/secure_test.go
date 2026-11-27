package secure

import (
	"bytes"
	"crypto/ecdh"
	"crypto/rand"
	"testing"

	"atomnet/internal/id"
)

func x25519Key(t *testing.T) ([32]byte, [32]byte) {
	t.Helper()
	key, err := ecdh.X25519().GenerateKey(rand.Reader)
	if err != nil {
		t.Fatalf("key: %v", err)
	}
	var priv, pub [32]byte
	copy(priv[:], key.Bytes())
	copy(pub[:], key.PublicKey().Bytes())
	return priv, pub
}

func handshake(t *testing.T) (*Session, *Session) {
	t.Helper()

	initPriv, initPub := x25519Key(t)
	respPriv, respPub := x25519Key(t)

	var from, to [id.Size]byte
	from[0] = 1
	to[0] = 2

	prologue := Prologue(42, from, to)

	initiator, err := NewInitiator(initPriv, initPub, respPub, to, prologue)
	if err != nil {
		t.Fatalf("initiator: %v", err)
	}
	msg1, sess, err := initiator.Write(nil)
	if err != nil {
		t.Fatalf("write msg1: %v", err)
	}
	if sess != nil {
		t.Fatal("initiator must not have a session after msg1")
	}

	responder, err := NewResponder(respPriv, respPub, from, prologue)
	if err != nil {
		t.Fatalf("responder: %v", err)
	}
	if sess, err := responder.Read(msg1); err != nil || sess != nil {
		t.Fatalf("read msg1: sess=%v err=%v", sess, err)
	}
	msg2, respSession, err := responder.Write(nil)
	if err != nil || respSession == nil {
		t.Fatalf("write msg2: sess=%v err=%v", respSession, err)
	}
	initSession, err := initiator.Read(msg2)
	if err != nil || initSession == nil {
		t.Fatalf("read msg2: sess=%v err=%v", initSession, err)
	}
	return initSession, respSession
}

func TestHandshakeAndBothDirections(t *testing.T) {
	initSession, respSession := handshake(t)

	seq, ciphertext, err := initSession.Seal([]byte("hello"))
	if err != nil {
		t.Fatalf("seal: %v", err)
	}
	plaintext, err := respSession.Open(seq, ciphertext)
	if err != nil {
		t.Fatalf("open: %v", err)
	}
	if !bytes.Equal(plaintext, []byte("hello")) {
		t.Fatalf("plaintext %q", plaintext)
	}

	seq, ciphertext, err = respSession.Seal([]byte("world"))
	if err != nil {
		t.Fatalf("seal reply: %v", err)
	}
	plaintext, err = initSession.Open(seq, ciphertext)
	if err != nil {
		t.Fatalf("open reply: %v", err)
	}
	if !bytes.Equal(plaintext, []byte("world")) {
		t.Fatalf("reply plaintext %q", plaintext)
	}
}

func TestReplayRejected(t *testing.T) {
	initSession, respSession := handshake(t)

	seq, ciphertext, err := initSession.Seal([]byte("once"))
	if err != nil {
		t.Fatalf("seal: %v", err)
	}
	if _, err := respSession.Open(seq, ciphertext); err != nil {
		t.Fatalf("first open: %v", err)
	}
	if _, err := respSession.Open(seq, ciphertext); err == nil {
		t.Fatal("replayed packet must be rejected")
	}
}

func TestOutOfOrderAccepted(t *testing.T) {
	initSession, respSession := handshake(t)

	type packet struct {
		seq  uint32
		data []byte
	}
	var packets []packet
	for _, msg := range []string{"one", "two", "three"} {
		seq, ct, err := initSession.Seal([]byte(msg))
		if err != nil {
			t.Fatalf("seal %s: %v", msg, err)
		}
		packets = append(packets, packet{seq: seq, data: ct})
	}

	for _, idx := range []int{2, 0, 1} {
		plaintext, err := respSession.Open(packets[idx].seq, packets[idx].data)
		if err != nil {
			t.Fatalf("open index %d: %v", idx, err)
		}
		if len(plaintext) == 0 {
			t.Fatal("empty plaintext")
		}
	}
}

func TestTamperedPacketRejected(t *testing.T) {
	initSession, respSession := handshake(t)

	seq, ciphertext, err := initSession.Seal([]byte("payload"))
	if err != nil {
		t.Fatalf("seal: %v", err)
	}
	ciphertext[0] ^= 0xFF
	if _, err := respSession.Open(seq, ciphertext); err == nil {
		t.Fatal("tampered packet must be rejected")
	}
}
