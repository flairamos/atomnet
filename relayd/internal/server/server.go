// Package server implements the atomnet relay.
//
// It terminates DTLS from devices and from peer relays, keeps an in-memory
// registry of online devices, pins routes and forwards opaque packets. It
// never inspects DATA payloads, never buffers packets and never writes session
// state to disk.
package server

import (
	"bytes"
	"context"
	"crypto/ed25519"
	"crypto/rand"
	"crypto/tls"
	"errors"
	"fmt"
	"log/slog"
	"net"
	"sync"
	"sync/atomic"
	"time"

	"github.com/pion/dtls/v3"

	"atomnet/internal/certs"
	"atomnet/internal/id"
	"atomnet/internal/ratelimit"
	"atomnet/internal/wire"
	"atomnet/relayd/internal/config"
	"atomnet/relayd/internal/registry"
	"atomnet/relayd/internal/route"
)

const (
	maxClockSkew         = 10 * time.Minute
	gcInterval           = 5 * time.Second
	peerHeartbeat        = 10 * time.Second
	peerTimeout          = 35 * time.Second
	peerHandshakeTimeout = 10 * time.Second
	peerDialTimeout      = 10 * time.Second
	lookupTimeout        = 1500 * time.Millisecond
	peerRefTTL           = 10 * time.Minute
	peerDialMaxBackoff   = 10 * time.Second
)

// peerConn is an established link to another relay.
type peerConn struct {
	id   [32]byte
	cfg  config.Peer
	conn *dtls.Conn

	mu     sync.Mutex
	remote string

	created   time.Time
	verified  atomic.Bool
	helloOnce sync.Once
	lastSeen  atomic.Int64 // unix nanoseconds
}

func (p *peerConn) Send(packet []byte) error {
	p.mu.Lock()
	defer p.mu.Unlock()
	_ = p.conn.SetWriteDeadline(time.Now().Add(5 * time.Second))
	_, err := p.conn.Write(packet)
	return err
}

func (p *peerConn) touch() { p.lastSeen.Store(time.Now().UnixNano()) }

func (p *peerConn) idle() time.Duration {
	return time.Since(time.Unix(0, p.lastSeen.Load()))
}

type topoEntry struct {
	ref     wire.PeerRef
	expires time.Time
}

type pendingLookup struct {
	upstream route.Side
	expires  time.Time
}

// Server is a single relay instance.
type Server struct {
	cfg         *config.Config
	log         *slog.Logger
	cert        tls.Certificate
	fingerprint string
	fpBytes     [32]byte
	relayID     [8]byte

	reg    *registry.Registry
	routes *route.Table
	hs     *ratelimit.Limiter
	pkts   *ratelimit.Limiter

	deviceLn   net.Listener
	peerLn     net.Listener
	deviceAddr net.Addr
	peerAddr   net.Addr

	mu    sync.Mutex
	conns map[*registry.Conn]struct{}
	byIP  map[string]int
	total int

	peerMu    sync.RWMutex
	peerCfgs  map[[32]byte]config.Peer
	peers     map[[32]byte]*peerConn
	peerConns map[*peerConn]struct{}
	topo      map[[32]byte]topoEntry
	pending   map[uint64]*pendingLookup

	done      chan struct{}
	closed    atomic.Bool
	closeOnce sync.Once
}

// New builds a server from cfg, generating a certificate if necessary.
func New(cfg *config.Config, logger *slog.Logger) (*Server, error) {
	if cfg == nil {
		return nil, errors.New("server: nil config")
	}
	if logger == nil {
		logger = slog.Default()
	}
	cfg.ApplyDefaults()
	if err := cfg.Validate(); err != nil {
		return nil, err
	}

	cert, fingerprint, created, err := certs.Ensure(cfg.CertFile, cfg.KeyFile, "atomnet-relay")
	if err != nil {
		return nil, err
	}
	if created {
		logger.Info("generated relay certificate",
			"path", cfg.CertFile,
			"fingerprint", fingerprint,
			"note", "pin this fingerprint in client and peer configs")
	}

	relayID, err := certs.ShortFingerprint(fingerprint)
	if err != nil {
		return nil, err
	}

	s := &Server{
		cfg:         cfg,
		log:         logger,
		cert:        cert,
		fingerprint: fingerprint,
		fpBytes:     certs.FingerprintBytes(cert.Certificate[0]),
		relayID:     relayID,
		reg:         registry.New(cfg.RegisterTTL()),
		routes:      route.New(cfg.RouteTTL()),
		hs:          ratelimit.New(cfg.Limits.HandshakePerSecondPerIP, cfg.Limits.HandshakeBurstPerIP),
		pkts:        ratelimit.New(cfg.Limits.PacketsPerSecondPerIP, cfg.Limits.PacketsBurstPerIP),
		conns:       make(map[*registry.Conn]struct{}),
		byIP:        make(map[string]int),
		peerCfgs:    make(map[[32]byte]config.Peer),
		peers:       make(map[[32]byte]*peerConn),
		peerConns:   make(map[*peerConn]struct{}),
		topo:        make(map[[32]byte]topoEntry),
		pending:     make(map[uint64]*pendingLookup),
		done:        make(chan struct{}),
	}
	if err := s.SetPeers(cfg.Peers); err != nil {
		return nil, err
	}
	return s, nil
}

// SetPeers replaces the configured peer set. Learned topology is untouched.
func (s *Server) SetPeers(peers []config.Peer) error {
	parsed := make(map[[32]byte]config.Peer, len(peers))
	for i, p := range peers {
		if p.Addr == "" || p.Fingerprint == "" {
			return fmt.Errorf("server: peers[%d] needs addr and fingerprint", i)
		}
		fp, err := certs.ParseFingerprint(p.Fingerprint)
		if err != nil {
			return fmt.Errorf("server: peers[%d]: %w", i, err)
		}
		if fp == s.fpBytes {
			continue
		}
		parsed[fp] = p
	}
	s.peerMu.Lock()
	s.peerCfgs = parsed
	s.peerMu.Unlock()
	return nil
}

// Fingerprint returns the relay certificate fingerprint.
func (s *Server) Fingerprint() string { return s.fingerprint }

// Addr returns the device listen address.
func (s *Server) Addr() net.Addr { return s.deviceAddr }

// PeerAddr returns the peer listen address.
func (s *Server) PeerAddr() net.Addr { return s.peerAddr }

// PeerCount reports how many peer relays are currently connected.
func (s *Server) PeerCount() int {
	s.peerMu.RLock()
	defer s.peerMu.RUnlock()
	return len(s.peers)
}

// Listen binds both UDP sockets and prepares the DTLS listeners.
func (s *Server) Listen() error {
	deviceAddr, err := net.ResolveUDPAddr("udp", s.cfg.Listen)
	if err != nil {
		return fmt.Errorf("server: resolve %q: %w", s.cfg.Listen, err)
	}
	deviceLn, err := dtls.ListenWithOptions("udp", deviceAddr,
		dtls.WithCertificates(s.cert),
		dtls.WithMTU(wire.MaxPacket),
		dtls.WithFlightInterval(500*time.Millisecond),
		dtls.WithOnConnectionAttempt(s.onConnectionAttempt),
	)
	if err != nil {
		return fmt.Errorf("server: listen %q: %w", s.cfg.Listen, err)
	}

	peerListen, err := net.ResolveUDPAddr("udp", s.cfg.PeerListen)
	if err != nil {
		_ = deviceLn.Close()
		return fmt.Errorf("server: resolve peer %q: %w", s.cfg.PeerListen, err)
	}
	peerLn, err := dtls.ListenWithOptions("udp", peerListen,
		dtls.WithCertificates(s.cert),
		dtls.WithMTU(wire.MaxPacket),
		dtls.WithFlightInterval(500*time.Millisecond),
	)
	if err != nil {
		_ = deviceLn.Close()
		return fmt.Errorf("server: listen peer %q: %w", s.cfg.PeerListen, err)
	}

	s.deviceLn = deviceLn
	s.peerLn = peerLn
	s.deviceAddr = deviceLn.Addr()
	s.peerAddr = peerLn.Addr()
	return nil
}

// Serve accepts connections until Close is called.
func (s *Server) Serve() error {
	if s.deviceLn == nil || s.peerLn == nil {
		return errors.New("server: Listen must be called first")
	}

	go s.sweep()
	s.startPeerDials()
	go s.acceptPeers()

	for {
		conn, err := s.deviceLn.Accept()
		if err != nil {
			if s.closed.Load() {
				return nil
			}
			continue
		}
		go s.handleDevice(conn)
	}
}

// Close stops both listeners and tears down every live connection.
func (s *Server) Close() error {
	var closeErr error
	s.closeOnce.Do(func() {
		s.closed.Store(true)
		close(s.done)
		if s.deviceLn != nil {
			closeErr = s.deviceLn.Close()
		}
		if s.peerLn != nil {
			_ = s.peerLn.Close()
		}
		s.mu.Lock()
		for c := range s.conns {
			_ = c.Close()
		}
		s.mu.Unlock()

		s.peerMu.Lock()
		for _, p := range s.peers {
			_ = p.conn.Close()
		}
		s.peerMu.Unlock()
	})
	return closeErr
}

func (s *Server) sweep() {
	ticker := time.NewTicker(gcInterval)
	defer ticker.Stop()

	for {
		select {
		case <-ticker.C:
			if n := s.reg.GC(); n > 0 {
				s.log.Debug("expired registrations", "count", n)
			}
			if n := s.routes.GC(); n > 0 {
				s.log.Debug("expired routes", "count", n)
			}
			s.hs.GC(5 * time.Minute)
			s.pkts.GC(5 * time.Minute)
			s.gcPending()
			s.gcTopo()
		case <-s.done:
			return
		}
	}
}

func (s *Server) gcPending() {
	now := time.Now()
	s.peerMu.Lock()
	for id, p := range s.pending {
		if now.After(p.expires) {
			delete(s.pending, id)
		}
	}
	s.peerMu.Unlock()
}

func (s *Server) gcTopo() {
	now := time.Now()
	s.peerMu.Lock()
	for id, entry := range s.topo {
		if now.After(entry.expires) {
			delete(s.topo, id)
		}
	}
	s.peerMu.Unlock()
}

func (s *Server) onConnectionAttempt(addr net.Addr) error {
	if s.closed.Load() {
		return errors.New("server: closing")
	}
	if !s.hs.Allow(hostOf(addr)) {
		return errors.New("server: handshake rate limited")
	}
	return nil
}

// ---------------------------------------------------------------- peers ----

func (s *Server) shouldDial(peer [32]byte) bool {
	return bytes.Compare(s.fpBytes[:], peer[:]) < 0
}

func (s *Server) startPeerDials() {
	s.peerMu.RLock()
	cfgs := make([]config.Peer, 0, len(s.peerCfgs))
	for id, cfg := range s.peerCfgs {
		if s.shouldDial(id) {
			cfgs = append(cfgs, cfg)
		}
	}
	s.peerMu.RUnlock()

	for _, cfg := range cfgs {
		go s.dialPeerLoop(cfg)
	}
	s.log.Debug("peer dials started", "count", len(cfgs), "configured", len(s.peerCfgs))
}

func (s *Server) dialPeerLoop(cfg config.Peer) {
	backoff := time.Second
	for {
		if s.closed.Load() {
			return
		}
		s.log.Debug("dialing peer", "addr", cfg.Addr)
		err := s.dialPeer(cfg)
		if err == nil {
			return
		}
		s.log.Debug("peer dial failed", "addr", cfg.Addr, "err", err)
		select {
		case <-time.After(backoff):
		case <-s.done:
			return
		}
		if backoff < peerDialMaxBackoff {
			backoff *= 2
		}
	}
}

func (s *Server) dialPeer(cfg config.Peer) error {
	raddr, err := net.ResolveUDPAddr("udp", cfg.Addr)
	if err != nil {
		return err
	}
	conn, err := dtls.Dial("udp", raddr, &dtls.Config{
		InsecureSkipVerify:    true,
		VerifyPeerCertificate: certs.VerifyPinned(cfg.Fingerprint),
		MTU:                   wire.MaxPacket,
	})
	if err != nil {
		return err
	}
	ctx, cancel := context.WithTimeout(context.Background(), peerDialTimeout)
	defer cancel()
	if err := conn.HandshakeContext(ctx); err != nil {
		_ = conn.Close()
		return err
	}

	fp, err := certs.ParseFingerprint(cfg.Fingerprint)
	if err != nil {
		_ = conn.Close()
		return err
	}
	return s.adoptPeer(fp, cfg, conn)
}

func (s *Server) acceptPeers() {
	s.log.Debug("accepting peers", "addr", s.peerAddr.String())
	for {
		conn, err := s.peerLn.Accept()
		if err != nil {
			if s.closed.Load() {
				return
			}
			s.log.Debug("peer accept error", "err", err)
			continue
		}
		dc, ok := conn.(*dtls.Conn)
		if !ok {
			_ = conn.Close()
			continue
		}

		pc := &peerConn{
			conn:    dc,
			remote:  dc.RemoteAddr().String(),
			created: time.Now(),
		}
		pc.touch()
		s.addPeerConn(pc)
		go s.readPeer(pc)
		go s.peerHeartbeat(pc)

		var nonce [8]byte
		if _, err := rand.Read(nonce[:]); err != nil {
			_ = dc.Close()
			continue
		}
		if pkt, err := wire.Build(wire.TypePeerChallenge, 0, 0,
			wire.PeerChallenge{Nonce: nonce}.Marshal()); err == nil {
			_ = pc.Send(pkt)
		}
	}
}

func (s *Server) adoptPeer(id [32]byte, cfg config.Peer, conn *dtls.Conn) error {
	pc := &peerConn{
		id:      id,
		cfg:     cfg,
		conn:    conn,
		remote:  conn.RemoteAddr().String(),
		created: time.Now(),
	}
	pc.touch()

	s.addPeerConn(pc)
	go s.readPeer(pc)
	go s.peerHeartbeat(pc)
	return nil
}

func (s *Server) addPeerConn(pc *peerConn) {
	s.peerMu.Lock()
	s.peerConns[pc] = struct{}{}
	s.peerMu.Unlock()
}

func (s *Server) markVerified(pc *peerConn) {
	if pc.verified.Swap(true) {
		return
	}
	s.peerMu.Lock()
	s.peers[pc.id] = pc
	s.peerMu.Unlock()
	s.log.Info("peer verified", "addr", pc.remote, "id", shortID(pc.id))
}

func (s *Server) dropPeer(pc *peerConn) {
	s.peerMu.Lock()
	delete(s.peerConns, pc)
	if cur, ok := s.peers[pc.id]; ok && cur == pc {
		delete(s.peers, pc.id)
	}
	s.peerMu.Unlock()
	_ = pc.conn.Close()
	s.log.Info("peer disconnected", "addr", pc.remote, "id", shortID(pc.id))
}

func (s *Server) sendPeerHello(pc *peerConn) {
	pc.helloOnce.Do(func() {
		hello := wire.PeerHello{
			DeviceAddr: s.cfg.Listen,
			PeerAddr:   s.cfg.PeerListen,
			Epoch:      1,
		}
		if pkt, err := wire.Build(wire.TypePeerHello, 0, 0, hello.Marshal()); err == nil {
			_ = pc.Send(pkt)
		}

		s.peerMu.RLock()
		refs := make([]wire.PeerRef, 0, len(s.peerCfgs))
		for id, cfg := range s.peerCfgs {
			refs = append(refs, wire.PeerRef{
				ID:         id,
				DeviceAddr: cfg.DeviceAddr,
				PeerAddr:   cfg.Addr,
				Hops:       1,
			})
		}
		self := wire.PeerRef{
			ID:         s.fpBytes,
			DeviceAddr: s.cfg.Listen,
			PeerAddr:   s.cfg.PeerListen,
			Hops:       1,
		}
		s.peerMu.RUnlock()

		for _, ref := range append([]wire.PeerRef{self}, refs...) {
			if pkt, err := wire.Build(wire.TypePeerRef, 0, 0, ref.Marshal()); err == nil {
				_ = pc.Send(pkt)
			}
		}
	})
}

func (s *Server) readPeer(pc *peerConn) {
	defer func() {
		s.dropPeer(pc)
		if pc.id != ([32]byte{}) && s.shouldDial(pc.id) {
			go func() {
				time.Sleep(time.Second)
				s.dialPeerLoop(pc.cfg)
			}()
		}
	}()

	buf := make([]byte, wire.MaxPacket)
	for {
		deadline := peerTimeout
		if !pc.verified.Load() {
			deadline = peerHandshakeTimeout
		}
		if err := pc.conn.SetReadDeadline(time.Now().Add(deadline)); err != nil {
			return
		}
		n, err := pc.conn.Read(buf)
		if err != nil {
			return
		}
		if n <= 0 || n > wire.MaxPacket {
			continue
		}
		pc.touch()

		h, err := wire.ParseHeader(buf[:n])
		if err != nil {
			continue
		}
		payload := wire.Payload(buf[:n])
		side := route.PeerSide(pc.id)

		if h.Type != wire.TypePeerHello && h.Type != wire.TypePeerRef &&
			h.Type != wire.TypePeerChallenge && h.Type != wire.TypePeerAuth &&
			!pc.verified.Load() {
			continue
		}

		switch h.Type {
		case wire.TypePeerChallenge:
			s.handlePeerChallenge(pc, payload)
		case wire.TypePeerAuth:
			s.handlePeerAuth(pc, payload)
		case wire.TypePeerHello:
			s.handlePeerHello(pc, payload)
		case wire.TypePeerRef:
			s.handlePeerRef(payload)
		case wire.TypePeerPing:
			if ping, err := wire.ParsePeerPing(payload); err == nil {
				if pkt, err := wire.Build(wire.TypePeerPong, 0, 0,
					wire.PeerPong{Nonce: ping.Nonce}.Marshal()); err == nil {
					_ = pc.Send(pkt)
				}
			}
		case wire.TypePeerPong:
			// lastSeen was already refreshed above.
		case wire.TypePeerBye:
			return
		case wire.TypeLookup:
			s.handleLookup(side, h, payload)
		case wire.TypeFound:
			s.handleLookupReply(side, h, payload, true)
		case wire.TypeNotFound:
			s.handleLookupReply(side, h, payload, false)
		case wire.TypeOpen:
			s.handleOpen(side, h, payload)
		case wire.TypeOpenAck, wire.TypeData, wire.TypeReject:
			s.forward(side, h.ID, buf[:n])
		}
	}
}

func authMessage(nonce [8]byte, self [32]byte) []byte {
	b := make([]byte, 0, 8+32)
	b = append(b, nonce[:]...)
	return append(b, self[:]...)
}

func (s *Server) handlePeerChallenge(pc *peerConn, payload []byte) {
	challenge, err := wire.ParsePeerChallenge(payload)
	if err != nil {
		return
	}
	sig, err := certs.Sign(s.cert, authMessage(challenge.Nonce, s.fpBytes))
	if err != nil {
		return
	}
	auth := wire.PeerAuth{
		Cert:  s.cert.Certificate[0],
		Nonce: challenge.Nonce,
		Sig:   sig,
	}
	if pkt, err := wire.Build(wire.TypePeerAuth, 0, 0, auth.Marshal()); err == nil {
		_ = pc.Send(pkt)
	}
}

func (s *Server) handlePeerAuth(pc *peerConn, payload []byte) {
	auth, err := wire.ParsePeerAuth(payload)
	if err != nil {
		_ = pc.conn.Close()
		return
	}
	fp := certs.FingerprintBytes(auth.Cert)

	s.peerMu.RLock()
	_, known := s.peerCfgs[fp]
	s.peerMu.RUnlock()
	if !known {
		s.log.Debug("peer auth: unknown certificate", "fp", shortID(fp))
		_ = pc.conn.Close()
		return
	}
	if err := certs.Verify(auth.Cert, authMessage(auth.Nonce, fp), auth.Sig); err != nil {
		s.log.Debug("peer auth: bad signature", "fp", shortID(fp), "err", err)
		_ = pc.conn.Close()
		return
	}
	if pc.id != ([32]byte{}) && pc.id != fp {
		_ = pc.conn.Close()
		return
	}
	pc.id = fp
	s.markVerified(pc)
	s.sendPeerHello(pc)
}

func (s *Server) peerHeartbeat(pc *peerConn) {
	ticker := time.NewTicker(peerHeartbeat)
	defer ticker.Stop()

	for {
		select {
		case <-ticker.C:
			if !pc.verified.Load() {
				if time.Since(pc.created) > peerHandshakeTimeout {
					_ = pc.conn.Close()
					return
				}
				continue
			}
			if pc.idle() > peerTimeout {
				_ = pc.conn.Close()
				return
			}
			ping := wire.PeerPing{Nonce: uint64(time.Now().UnixNano())}
			pkt, err := wire.Build(wire.TypePeerPing, 0, 0, ping.Marshal())
			if err != nil {
				continue
			}
			if err := pc.Send(pkt); err != nil {
				return
			}
		case <-s.done:
			return
		}
	}
}

func (s *Server) handlePeerHello(pc *peerConn, payload []byte) {
	if pc.id == ([32]byte{}) {
		return
	}
	hello, err := wire.ParsePeerHello(payload)
	if err != nil {
		return
	}
	if !pc.verified.Load() {
		// Only a relay that verified our signature sends its hello.
		s.markVerified(pc)
		s.sendPeerHello(pc)
	}
	s.peerMu.Lock()
	s.topo[pc.id] = topoEntry{
		ref: wire.PeerRef{
			ID:         pc.id,
			DeviceAddr: hello.DeviceAddr,
			PeerAddr:   hello.PeerAddr,
			Hops:       1,
		},
		expires: time.Now().Add(peerRefTTL),
	}
	s.peerMu.Unlock()
}

func (s *Server) handlePeerRef(payload []byte) {
	ref, err := wire.ParsePeerRef(payload)
	if err != nil {
		return
	}
	if ref.ID == s.fpBytes {
		return
	}
	s.peerMu.Lock()
	s.topo[ref.ID] = topoEntry{ref: ref, expires: time.Now().Add(peerRefTTL)}
	s.peerMu.Unlock()
	s.log.Debug("learned peer", "id", shortID(ref.ID), "peer_addr", ref.PeerAddr, "hops", ref.Hops)
}

func (s *Server) peersExcept(exclude route.Side) []*peerConn {
	s.peerMu.RLock()
	defer s.peerMu.RUnlock()

	out := make([]*peerConn, 0, len(s.peers))
	for id, p := range s.peers {
		if exclude.IsPeer && id == exclude.Peer {
			continue
		}
		out = append(out, p)
	}
	return out
}

func (s *Server) broadcastPeers(exclude route.Side, packet []byte) {
	for _, p := range s.peersExcept(exclude) {
		_ = p.Send(packet)
	}
}

// -------------------------------------------------------------- devices ----

func (s *Server) handleDevice(c net.Conn) {
	ip := hostOf(c.RemoteAddr())
	if !s.acquire(ip) {
		_ = c.Close()
		return
	}
	defer s.release(ip)

	dc := registry.NewConn(c)
	s.addConn(dc)
	defer func() {
		s.removeConn(dc)
		_ = c.Close()
	}()

	var device [id.Size]byte
	registered := false
	idle := s.cfg.IdleTimeout()
	buf := make([]byte, wire.MaxPacket+1)

	for {
		if err := c.SetReadDeadline(time.Now().Add(idle)); err != nil {
			return
		}
		n, err := c.Read(buf)
		if err != nil {
			return
		}
		if n <= 0 || n > wire.MaxPacket {
			continue
		}

		h, err := wire.ParseHeader(buf[:n])
		if err != nil {
			continue
		}
		if !s.pkts.Allow(ip) {
			continue
		}
		side := route.DeviceSide(device)

		switch h.Type {
		case wire.TypeRegister:
			dev, ok := s.handleRegister(dc, h, buf[:n])
			if !ok {
				return
			}
			device = dev
			registered = true
		case wire.TypeKeepalive:
			if registered {
				s.reg.Touch(device, dc)
			}
		case wire.TypeLookup:
			if registered {
				s.handleLookup(side, h, wire.Payload(buf[:n]))
			}
		case wire.TypeOpen:
			if registered {
				s.handleOpen(side, h, wire.Payload(buf[:n]))
			}
		case wire.TypeOpenAck, wire.TypeData, wire.TypeReject:
			if registered {
				s.forward(side, h.ID, buf[:n])
			}
		}
	}
}

func (s *Server) handleRegister(dc *registry.Conn, h wire.Header, packet []byte) ([id.Size]byte, bool) {
	var zero [id.Size]byte

	reg, err := wire.ParseRegister(wire.Payload(packet))
	if err != nil {
		s.log.Debug("bad register", "err", err)
		return zero, false
	}

	pub := ed25519.PublicKey(reg.EdPub[:])
	derived, err := id.FromEd25519(pub)
	if err != nil || derived != reg.DeviceID {
		s.log.Debug("register device id mismatch")
		return zero, false
	}
	if !ed25519.Verify(pub, reg.SignedData(), reg.Sig[:]) {
		s.log.Debug("register signature invalid", "device", id.Encode(derived))
		return zero, false
	}
	if skew := time.Since(time.Unix(reg.TS, 0)); skew > maxClockSkew || skew < -maxClockSkew {
		s.log.Debug("register timestamp out of range")
		return zero, false
	}

	dc.SetDevice(reg.DeviceID)
	old := s.reg.Register(&registry.Entry{
		Device: reg.DeviceID,
		EdPub:  reg.EdPub,
		XPub:   reg.XPub,
		Conn:   dc,
		Remote: dc.RemoteAddr().String(),
	})
	if old != nil {
		s.log.Debug("replacing stale connection", "device", id.Encode(reg.DeviceID))
		_ = old.Close()
	}

	reply, err := wire.Build(wire.TypeRegistered, h.ID, 0,
		wire.Registered{TTL: uint16(s.cfg.RegisterTTL() / time.Second)}.Marshal())
	if err == nil {
		_ = dc.WritePacket(reply)
	}
	s.log.Debug("registered", "device", id.Encode(reg.DeviceID), "remote", dc.RemoteAddr())
	return reg.DeviceID, true
}

// -------------------------------------------------------------- routing ----

func (s *Server) handleLookup(from route.Side, h wire.Header, payload []byte) {
	lookup, err := wire.ParseLookup(payload)
	if err != nil {
		return
	}

	if _, ok := s.reg.Get(lookup.Target); ok {
		s.routes.Install(h.ID, from, route.DeviceSide(lookup.Target))
		s.sendFound(from, h.ID, lookup)
		return
	}

	if h.TTL > 0 && len(s.peersExcept(from)) > 0 {
		s.peerMu.Lock()
		s.pending[h.ID] = &pendingLookup{
			upstream: from,
			expires:  time.Now().Add(lookupTimeout),
		}
		s.peerMu.Unlock()

		pkt, err := wire.BuildTTL(wire.TypeLookup, h.ID, h.Seq, h.TTL-1, payload)
		if err != nil {
			return
		}
		s.broadcastPeers(from, pkt)
		return
	}

	s.sendNotFound(from, h.ID, lookup)
}

func (s *Server) handleLookupReply(from route.Side, h wire.Header, payload []byte, found bool) {
	s.peerMu.Lock()
	p, ok := s.pending[h.ID]
	if ok {
		delete(s.pending, h.ID)
	}
	s.peerMu.Unlock()
	if !ok {
		return
	}

	if found {
		s.routes.Install(h.ID, p.upstream, from)
		if pkt, err := wire.Build(wire.TypeFound, h.ID, h.Seq, payload); err == nil {
			s.sendTo(p.upstream, pkt)
		}
		return
	}

	if pkt, err := wire.Build(wire.TypeNotFound, h.ID, h.Seq, payload); err == nil {
		s.sendTo(p.upstream, pkt)
	}
}

func (s *Server) sendFound(to route.Side, routeID uint64, lookup wire.Lookup) {
	found := wire.Found{
		Target:  lookup.Target,
		RelayID: s.relayID,
		NextHop: s.relayID,
		Nonce:   lookup.Nonce,
	}
	if pkt, err := wire.Build(wire.TypeFound, routeID, 0, found.Marshal()); err == nil {
		s.sendTo(to, pkt)
	}
}

func (s *Server) sendNotFound(to route.Side, routeID uint64, lookup wire.Lookup) {
	nf := wire.NotFound{Target: lookup.Target, Nonce: lookup.Nonce}
	if pkt, err := wire.Build(wire.TypeNotFound, routeID, 0, nf.Marshal()); err == nil {
		s.sendTo(to, pkt)
	}
}

func (s *Server) handleOpen(from route.Side, h wire.Header, payload []byte) {
	open, err := wire.ParseOpen(payload)
	if err != nil {
		return
	}

	if _, ok := s.reg.Get(open.Target); ok {
		s.routes.Install(h.ID, from, route.DeviceSide(open.Target))
		s.sendTo(route.DeviceSide(open.Target), rebuild(h, payload))
		return
	}

	if to, ok := s.routes.Other(h.ID, from); ok {
		s.sendTo(to, rebuild(h, payload))
	}
}

func (s *Server) forward(from route.Side, routeID uint64, packet []byte) {
	to, ok := s.routes.Other(routeID, from)
	if !ok {
		return
	}
	s.sendTo(to, packet)
}

func (s *Server) sendTo(to route.Side, packet []byte) {
	if to.IsPeer {
		s.peerMu.RLock()
		p := s.peers[to.Peer]
		s.peerMu.RUnlock()
		if p != nil {
			_ = p.Send(packet)
		}
		return
	}
	if entry, ok := s.reg.Get(to.Device); ok {
		_ = entry.Conn.WritePacket(packet)
	}
}

func rebuild(h wire.Header, payload []byte) []byte {
	pkt, err := wire.Build(h.Type, h.ID, h.Seq, payload)
	if err != nil {
		return nil
	}
	return pkt
}

// ------------------------------------------------------------ resources ----

func (s *Server) acquire(ip string) bool {
	s.mu.Lock()
	defer s.mu.Unlock()

	if s.total >= s.cfg.Limits.MaxConnsTotal {
		return false
	}
	if s.byIP[ip] >= s.cfg.Limits.MaxConnsPerIP {
		return false
	}
	s.byIP[ip]++
	s.total++
	return true
}

func (s *Server) release(ip string) {
	s.mu.Lock()
	defer s.mu.Unlock()

	if s.byIP[ip] > 1 {
		s.byIP[ip]--
	} else {
		delete(s.byIP, ip)
	}
	if s.total > 0 {
		s.total--
	}
}

func (s *Server) addConn(c *registry.Conn) {
	s.mu.Lock()
	s.conns[c] = struct{}{}
	s.mu.Unlock()
}

func (s *Server) removeConn(c *registry.Conn) {
	s.mu.Lock()
	delete(s.conns, c)
	s.mu.Unlock()
}

func hostOf(a net.Addr) string {
	if a == nil {
		return ""
	}
	host, _, err := net.SplitHostPort(a.String())
	if err != nil {
		return a.String()
	}
	return host
}

func shortID(v [32]byte) string {
	return fmt.Sprintf("%x", v[:4])
}
