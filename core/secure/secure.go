// Package secure implements the end-to-end layer.
//
// A Noise IK handshake authenticates both devices and negotiates two cipher
// states. Data packets then use explicit sequence numbers as nonces so that
// loss, reordering and duplication are handled at the datagram layer instead
// of breaking the cipher state.
package secure

import (
	"encoding/binary"
	"errors"
	"fmt"
	"sync"

	"github.com/flynn/noise"

	"atomnet/internal/id"
)

// ProloguePrefix domain separates atomnet handshakes from other Noise users.
const ProloguePrefix = "atomnet/v1"

const replayWindow = 64

var (
	// ErrReplay is returned for a duplicated or too old sequence number.
	ErrReplay = errors.New("secure: replayed or stale packet")
	// ErrNotReady is returned when a handshake has not completed yet.
	ErrNotReady = errors.New("secure: handshake not complete")
)

func cipherSuite() noise.CipherSuite {
	return noise.NewCipherSuite(noise.DH25519, noise.CipherChaChaPoly, noise.HashSHA256)
}

// Prologue binds a handshake to the route and to both device identities.
func Prologue(routeID uint64, from, to [id.Size]byte) []byte {
	b := make([]byte, 0, len(ProloguePrefix)+8+2*id.Size)
	b = append(b, ProloguePrefix...)
	var tmp [8]byte
	binary.BigEndian.PutUint64(tmp[:], routeID)
	b = append(b, tmp[:]...)
	b = append(b, from[:]...)
	b = append(b, to[:]...)
	return b
}

// Handshake wraps one side of a Noise IK exchange.
type Handshake struct {
	hs        *noise.HandshakeState
	initiator bool
	peer      [id.Size]byte
}

// NewInitiator starts a handshake with a peer whose X25519 key is known.
func NewInitiator(xPriv, xPub, peerStatic [32]byte, peer [id.Size]byte, prologue []byte) (*Handshake, error) {
	hs, err := noise.NewHandshakeState(noise.Config{
		CipherSuite:   cipherSuite(),
		Pattern:       noise.HandshakeIK,
		Initiator:     true,
		StaticKeypair: noise.DHKey{Private: xPriv[:], Public: xPub[:]},
		PeerStatic:    peerStatic[:],
		Prologue:      prologue,
	})
	if err != nil {
		return nil, fmt.Errorf("secure: initiator handshake: %w", err)
	}
	return &Handshake{hs: hs, initiator: true, peer: peer}, nil
}

// NewResponder accepts a handshake from an unknown peer.
func NewResponder(xPriv, xPub [32]byte, peer [id.Size]byte, prologue []byte) (*Handshake, error) {
	hs, err := noise.NewHandshakeState(noise.Config{
		CipherSuite:   cipherSuite(),
		Pattern:       noise.HandshakeIK,
		Initiator:     false,
		StaticKeypair: noise.DHKey{Private: xPriv[:], Public: xPub[:]},
		Prologue:      prologue,
	})
	if err != nil {
		return nil, fmt.Errorf("secure: responder handshake: %w", err)
	}
	return &Handshake{hs: hs, initiator: false, peer: peer}, nil
}

// Write produces the next handshake message. A non nil session is returned
// once the handshake completes.
func (h *Handshake) Write(payload []byte) ([]byte, *Session, error) {
	msg, first, second, err := h.hs.WriteMessage(nil, payload)
	if err != nil {
		return nil, nil, fmt.Errorf("secure: write handshake: %w", err)
	}
	return msg, h.session(first, second), nil
}

// Read consumes the peer's handshake message.
func (h *Handshake) Read(msg []byte) (*Session, error) {
	_, first, second, err := h.hs.ReadMessage(nil, msg)
	if err != nil {
		return nil, fmt.Errorf("secure: read handshake: %w", err)
	}
	return h.session(first, second), nil
}

// PeerStatic returns the peer's X25519 static key learned during the
// handshake. For a responder this is only available after Read.
func (h *Handshake) PeerStatic() []byte { return h.hs.PeerStatic() }

func (h *Handshake) session(first, second *noise.CipherState) *Session {
	if first == nil || second == nil {
		return nil
	}
	s := &Session{peer: h.peer}
	if h.initiator {
		s.tx, s.rx = first, second
	} else {
		s.tx, s.rx = second, first
	}
	return s
}

// Session is an established end-to-end channel.
type Session struct {
	mu   sync.Mutex
	tx   *noise.CipherState
	rx   *noise.CipherState
	seq  uint32
	peer [id.Size]byte

	rxMax  uint32
	rxBits uint64
}

// Peer returns the remote device id.
func (s *Session) Peer() [id.Size]byte { return s.peer }

// Seal encrypts plaintext and returns the sequence number to put in the packet
// header together with the ciphertext.
func (s *Session) Seal(plaintext []byte) (uint32, []byte, error) {
	s.mu.Lock()
	defer s.mu.Unlock()

	if s.tx == nil {
		return 0, nil, ErrNotReady
	}
	s.seq++
	seq := s.seq
	s.tx.SetNonce(uint64(seq))
	ciphertext, err := s.tx.Encrypt(nil, nil, plaintext)
	if err != nil {
		return 0, nil, fmt.Errorf("secure: seal: %w", err)
	}
	return seq, ciphertext, nil
}

// Open decrypts a packet and rejects duplicates.
func (s *Session) Open(seq uint32, ciphertext []byte) ([]byte, error) {
	s.mu.Lock()
	defer s.mu.Unlock()

	if s.rx == nil {
		return nil, ErrNotReady
	}
	if !s.accept(seq) {
		return nil, ErrReplay
	}
	s.rx.SetNonce(uint64(seq))
	plaintext, err := s.rx.Decrypt(nil, nil, ciphertext)
	if err != nil {
		return nil, fmt.Errorf("secure: open: %w", err)
	}
	return plaintext, nil
}

// accept applies a 64 packet sliding replay window.
func (s *Session) accept(seq uint32) bool {
	if seq > s.rxMax {
		shift := seq - s.rxMax
		if shift >= replayWindow {
			s.rxBits = 0
		} else {
			s.rxBits <<= shift
		}
		s.rxBits |= 1
		s.rxMax = seq
		return true
	}
	diff := s.rxMax - seq
	if diff >= replayWindow {
		return false
	}
	mask := uint64(1) << diff
	if s.rxBits&mask != 0 {
		return false
	}
	s.rxBits |= mask
	return true
}
