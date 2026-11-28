// Package client implements the atomnet device side: registration, lookup,
// end-to-end session setup and text exchange over a relay.
package client

import (
	"context"
	"crypto/ed25519"
	"crypto/rand"
	"encoding/binary"
	"errors"
	"fmt"
	"log/slog"
	"sync"
	"time"

	"atomnet/core/identity"
	"atomnet/core/link"
	"atomnet/core/secure"
	"atomnet/internal/id"
	"atomnet/internal/wire"
)

const (
	// KeepaliveInterval is how often the client refreshes its registration.
	KeepaliveInterval = 10 * time.Second
	// MaxTextLen bounds a chat message so that a packet stays within the MTU.
	MaxTextLen = 1000
	// MaxRTPPacket bounds one RTP packet. The relay forwards it as a single
	// datagram: no reassembly, no buffering.
	MaxRTPPacket = 1100

	kindText = 1
	kindRTP  = 6
)

// ErrClosed is returned once the client has shut down.
var ErrClosed = errors.New("client: closed")

// ErrOffline is returned when the relay has no registration for the peer.
var ErrOffline = errors.New("client: peer is offline")

// Session is an established end-to-end channel with a peer.
type Session struct {
	secure  *secure.Session
	routeID uint64
	peer    identity.Contact
}

// Peer returns the remote contact.
func (s *Session) Peer() identity.Contact { return s.peer }

// Client is one device's connection to one relay.
type Client struct {
	ident *identity.Identity
	link  *link.Link
	log   *slog.Logger

	mu          sync.Mutex
	sessions    map[uint64]*Session
	byPeer      map[[id.Size]byte]*Session
	lookupWait  map[uint64]chan bool
	ackWait     map[uint64]chan []byte
	onMessage   func(peer identity.Contact, text string)
	onSession   func(peer identity.Contact)
	onFileOffer func(s *Session, offer FileOffer)
	onRTP       func(peer identity.Contact, packet []byte)

	filesMu sync.Mutex
	sends   map[uint64]*sendFileState
	recvs   map[uint64]*recvFileState

	registered chan struct{}
	regOnce    sync.Once
	closed     chan struct{}
	closeOnce  sync.Once

	errMu sync.Mutex
	err   error
}

// Dial connects to a relay, registers the device and starts the read loop.
func Dial(ctx context.Context, relayAddr, fingerprint string, ident *identity.Identity, logger *slog.Logger) (*Client, error) {
	if ident == nil {
		return nil, errors.New("client: nil identity")
	}
	if logger == nil {
		logger = slog.Default()
	}

	l, err := link.Dial(ctx, relayAddr, fingerprint)
	if err != nil {
		return nil, err
	}

	c := &Client{
		ident:      ident,
		link:       l,
		log:        logger,
		sessions:   make(map[uint64]*Session),
		byPeer:     make(map[[id.Size]byte]*Session),
		lookupWait: make(map[uint64]chan bool),
		ackWait:    make(map[uint64]chan []byte),
		sends:      make(map[uint64]*sendFileState),
		recvs:      make(map[uint64]*recvFileState),
		registered: make(chan struct{}),
		closed:     make(chan struct{}),
	}

	go c.readLoop()

	if err := c.register(ctx); err != nil {
		_ = c.Close()
		return nil, err
	}
	go c.keepaliveLoop()

	return c, nil
}

// DeviceID returns this client's device id.
func (c *Client) DeviceID() [id.Size]byte { return c.ident.DeviceID() }

// OnMessage registers a callback for incoming text.
func (c *Client) OnMessage(fn func(peer identity.Contact, text string)) {
	c.mu.Lock()
	c.onMessage = fn
	c.mu.Unlock()
}

// OnSession registers a callback for newly established sessions.
func (c *Client) OnSession(fn func(peer identity.Contact)) {
	c.mu.Lock()
	c.onSession = fn
	c.mu.Unlock()
}

// OnRTP registers a callback for incoming RTP packets. The callback runs on
// the read loop and must not block.
func (c *Client) OnRTP(fn func(peer identity.Contact, packet []byte)) {
	c.mu.Lock()
	c.onRTP = fn
	c.mu.Unlock()
}

// Err returns the error that stopped the client, if any.
func (c *Client) Err() error {
	c.errMu.Lock()
	defer c.errMu.Unlock()
	if c.err != nil {
		return c.err
	}
	return ErrClosed
}

// Wait blocks until the client stops.
func (c *Client) Wait() error {
	<-c.closed
	return c.Err()
}

// Close stops the client.
func (c *Client) Close() error {
	c.closeOnce.Do(func() {
		close(c.closed)
		_ = c.link.Close()
	})
	return nil
}

func (c *Client) register(ctx context.Context) error {
	reg := wire.Register{
		DeviceID: c.ident.DeviceID(),
		TS:       time.Now().Unix(),
	}
	copy(reg.EdPub[:], c.ident.EdPublic())
	reg.XPub = c.ident.XPublic()
	copy(reg.Sig[:], c.ident.Sign(reg.SignedData()))

	if err := c.send(wire.TypeRegister, 0, reg.Marshal()); err != nil {
		return err
	}

	select {
	case <-c.registered:
		return nil
	case <-ctx.Done():
		return ctx.Err()
	case <-c.closed:
		return c.Err()
	}
}

func (c *Client) keepaliveLoop() {
	ticker := time.NewTicker(KeepaliveInterval)
	defer ticker.Stop()

	for {
		select {
		case <-ticker.C:
			if err := c.send(wire.TypeKeepalive, 0, nil); err != nil {
				return
			}
		case <-c.closed:
			return
		}
	}
}

func (c *Client) readLoop() {
	buf := make([]byte, wire.MaxPacket)
	for {
		n, err := c.link.Recv(buf)
		if err != nil {
			c.fail(err)
			return
		}
		if n <= 0 || n > wire.MaxPacket {
			continue
		}
		h, err := wire.ParseHeader(buf[:n])
		if err != nil {
			continue
		}
		payload := wire.Payload(buf[:n])

		switch h.Type {
		case wire.TypeRegistered:
			c.regOnce.Do(func() { close(c.registered) })
		case wire.TypeFound:
			c.resolveLookup(h.ID, true)
		case wire.TypeNotFound:
			c.resolveLookup(h.ID, false)
		case wire.TypeOpen:
			c.handleOpen(h, payload)
		case wire.TypeOpenAck:
			c.resolveAck(h.ID, payload)
		case wire.TypeData:
			c.handleData(h, payload)
		case wire.TypeReject:
			c.dropSession(h.ID)
		}
	}
}

func (c *Client) handleOpen(h wire.Header, payload []byte) {
	open, err := wire.ParseOpen(payload)
	if err != nil {
		return
	}
	if open.Target != c.ident.DeviceID() {
		return
	}

	pub := ed25519.PublicKey(open.EdPub[:])
	if id.MustFromEd25519(pub) != open.From {
		return
	}
	if !ed25519.Verify(pub, open.SignedData(), open.Sig[:]) {
		c.log.Debug("rejected OPEN with bad signature", "from", id.Encode(open.From))
		return
	}

	prologue := secure.Prologue(h.ID, open.From, open.Target)
	hs, err := secure.NewResponder(c.ident.XPrivate(), c.ident.XPublic(), open.From, prologue)
	if err != nil {
		return
	}
	if _, err := hs.Read(open.Body); err != nil {
		c.log.Debug("noise read failed", "err", err)
		return
	}

	msg2, secureSession, err := hs.Write(nil)
	if err != nil || secureSession == nil {
		c.log.Debug("noise write failed", "err", err)
		return
	}

	contact := identity.Contact{DeviceID: open.From, EdPub: open.EdPub}
	copy(contact.XPub[:], hs.PeerStatic())

	sess := &Session{secure: secureSession, routeID: h.ID, peer: contact}
	c.storeSession(sess)

	if err := c.send(wire.TypeOpenAck, h.ID, msg2); err != nil {
		return
	}

	c.mu.Lock()
	cb := c.onSession
	c.mu.Unlock()
	if cb != nil {
		cb(contact)
	}
}

func (c *Client) handleData(h wire.Header, payload []byte) {
	c.mu.Lock()
	sess := c.sessions[h.ID]
	c.mu.Unlock()
	if sess == nil {
		return
	}

	plaintext, err := sess.secure.Open(h.Seq, payload)
	if err != nil {
		c.log.Debug("data decrypt failed", "err", err)
		return
	}
	if len(plaintext) < 1 {
		return
	}
	switch plaintext[0] {
	case kindText:
		if len(plaintext) < 9 {
			return
		}
		text := string(plaintext[9:])
		c.mu.Lock()
		cb := c.onMessage
		c.mu.Unlock()
		if cb != nil {
			cb(sess.peer, text)
		}
	case kindFileOffer:
		c.handleFileOffer(sess, plaintext)
	case kindFileGet:
		c.handleFileGet(sess, plaintext)
	case kindFileChunk:
		c.handleFileChunk(sess, plaintext)
	case kindFileDone:
		c.handleFileDone(plaintext)
	case kindRTP:
		if len(plaintext) < 2 {
			return
		}
		packet := append([]byte(nil), plaintext[1:]...)
		c.mu.Lock()
		cb := c.onRTP
		c.mu.Unlock()
		if cb != nil {
			cb(sess.peer, packet)
		}
	}
}

// Lookup asks the relay whether target is currently registered.
func (c *Client) Lookup(ctx context.Context, target [id.Size]byte) (bool, error) {
	routeID, err := randomID()
	if err != nil {
		return false, err
	}
	return c.lookupOn(ctx, routeID, target)
}

func (c *Client) lookupOn(ctx context.Context, routeID uint64, target [id.Size]byte) (bool, error) {
	ch := make(chan bool, 1)
	c.mu.Lock()
	c.lookupWait[routeID] = ch
	c.mu.Unlock()
	defer func() {
		c.mu.Lock()
		delete(c.lookupWait, routeID)
		c.mu.Unlock()
	}()

	lookup := wire.Lookup{Target: target}
	if _, err := rand.Read(lookup.Nonce[:]); err != nil {
		return false, err
	}
	if err := c.sendTTL(wire.TypeLookup, routeID, 1, lookup.Marshal()); err != nil {
		return false, err
	}

	select {
	case online := <-ch:
		return online, nil
	case <-ctx.Done():
		return false, ctx.Err()
	case <-c.closed:
		return false, c.Err()
	}
}

// OpenSession performs the Noise handshake with peer and returns the session.
//
// It first looks the peer up using the same route id that the handshake will
// use, so every relay on the path installs a route before OPEN arrives.
func (c *Client) OpenSession(ctx context.Context, peer identity.Contact) (*Session, error) {
	routeID, err := randomID()
	if err != nil {
		return nil, err
	}

	online, err := c.lookupOn(ctx, routeID, peer.DeviceID)
	if err != nil {
		return nil, err
	}
	if !online {
		return nil, ErrOffline
	}

	prologue := secure.Prologue(routeID, c.ident.DeviceID(), peer.DeviceID)
	hs, err := secure.NewInitiator(c.ident.XPrivate(), c.ident.XPublic(), peer.XPub, peer.DeviceID, prologue)
	if err != nil {
		return nil, err
	}
	msg1, secureSession, err := hs.Write(nil)
	if err != nil {
		return nil, err
	}
	if secureSession != nil {
		return nil, errors.New("client: handshake completed too early")
	}

	ackCh := make(chan []byte, 1)
	c.mu.Lock()
	c.ackWait[routeID] = ackCh
	c.mu.Unlock()
	defer func() {
		c.mu.Lock()
		delete(c.ackWait, routeID)
		c.mu.Unlock()
	}()

	open := wire.Open{
		From:   c.ident.DeviceID(),
		Target: peer.DeviceID,
		Body:   msg1,
	}
	copy(open.EdPub[:], c.ident.EdPublic())
	copy(open.Sig[:], c.ident.Sign(open.SignedData()))

	if err := c.send(wire.TypeOpen, routeID, open.Marshal()); err != nil {
		return nil, err
	}

	select {
	case msg2 := <-ackCh:
		s, err := hs.Read(msg2)
		if err != nil {
			return nil, err
		}
		if s == nil {
			return nil, errors.New("client: handshake did not complete")
		}
		sess := &Session{secure: s, routeID: routeID, peer: peer}
		c.storeSession(sess)
		return sess, nil
	case <-ctx.Done():
		return nil, ctx.Err()
	case <-c.closed:
		return nil, c.Err()
	}
}

// SendText sends one message on an established session.
func (c *Client) SendText(s *Session, text string) error {
	if s == nil {
		return errors.New("client: nil session")
	}
	if len(text) > MaxTextLen {
		return fmt.Errorf("client: text is %d bytes, limit is %d", len(text), MaxTextLen)
	}

	msgID := make([]byte, 8)
	if _, err := rand.Read(msgID); err != nil {
		return err
	}
	plaintext := make([]byte, 9+len(text))
	plaintext[0] = kindText
	copy(plaintext[1:9], msgID)
	copy(plaintext[9:], text)

	return c.sendEnvelope(s, plaintext)
}

// SendRTP forwards one RTP packet. It is sent as a single datagram and is
// never retransmitted, reassembled or buffered.
func (c *Client) SendRTP(s *Session, packet []byte) error {
	if s == nil {
		return errors.New("client: nil session")
	}
	if len(packet) == 0 {
		return errors.New("client: empty RTP packet")
	}
	if len(packet) > MaxRTPPacket {
		return fmt.Errorf("client: RTP packet is %d bytes, limit is %d", len(packet), MaxRTPPacket)
	}

	plaintext := make([]byte, 1+len(packet))
	plaintext[0] = kindRTP
	copy(plaintext[1:], packet)
	return c.sendEnvelope(s, plaintext)
}

// SessionFor returns the live session with a device, if any.
func (c *Client) SessionFor(device [id.Size]byte) (*Session, bool) {
	c.mu.Lock()
	defer c.mu.Unlock()
	s, ok := c.byPeer[device]
	return s, ok
}

func (c *Client) storeSession(s *Session) {
	c.mu.Lock()
	c.sessions[s.routeID] = s
	c.byPeer[s.peer.DeviceID] = s
	c.mu.Unlock()
}

func (c *Client) dropSession(routeID uint64) {
	c.mu.Lock()
	if s, ok := c.sessions[routeID]; ok {
		delete(c.sessions, routeID)
		delete(c.byPeer, s.peer.DeviceID)
	}
	c.mu.Unlock()
}

func (c *Client) resolveLookup(routeID uint64, online bool) {
	c.mu.Lock()
	ch := c.lookupWait[routeID]
	c.mu.Unlock()
	if ch == nil {
		return
	}
	select {
	case ch <- online:
	default:
	}
}

func (c *Client) resolveAck(routeID uint64, payload []byte) {
	c.mu.Lock()
	ch := c.ackWait[routeID]
	c.mu.Unlock()
	if ch == nil {
		return
	}
	copied := append([]byte(nil), payload...)
	select {
	case ch <- copied:
	default:
	}
}

func (c *Client) send(t wire.Type, routeID uint64, payload []byte) error {
	return c.sendTTL(t, routeID, 0, payload)
}

func (c *Client) sendTTL(t wire.Type, routeID uint64, ttl uint8, payload []byte) error {
	packet, err := wire.BuildTTL(t, routeID, 0, ttl, payload)
	if err != nil {
		return err
	}
	return c.link.Send(packet)
}

func (c *Client) fail(err error) {
	c.errMu.Lock()
	if c.err == nil {
		c.err = err
	}
	c.errMu.Unlock()

	c.closeOnce.Do(func() {
		close(c.closed)
		_ = c.link.Close()
	})
}

func randomID() (uint64, error) {
	var b [8]byte
	if _, err := rand.Read(b[:]); err != nil {
		return 0, err
	}
	v := binary.BigEndian.Uint64(b[:])
	if v == 0 {
		v = 1
	}
	return v, nil
}
