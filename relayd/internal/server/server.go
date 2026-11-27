// Package server implements the atomnet relay.
//
// It terminates DTLS from clients and peers, keeps an in-memory registry of
// online devices, pins routes and forwards opaque packets between them. It
// never inspects DATA payloads, never buffers packets and never writes session
// state to disk.
package server

import (
	"crypto/ed25519"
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

// maxClockSkew bounds how far a REGISTER timestamp may be from local time.
const maxClockSkew = 10 * time.Minute

// registrationGCInterval is how often expired entries are swept.
const registrationGCInterval = 5 * time.Second

// Server is a single relay instance.
type Server struct {
	cfg         *config.Config
	log         *slog.Logger
	cert        tls.Certificate
	fingerprint string
	relayID     [8]byte

	reg    *registry.Registry
	routes *route.Table
	hs     *ratelimit.Limiter
	pkts   *ratelimit.Limiter

	ln   net.Listener
	addr net.Addr

	mu    sync.Mutex
	conns map[*registry.Conn]struct{}
	byIP  map[string]int
	total int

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

	return &Server{
		cfg:         cfg,
		log:         logger,
		cert:        cert,
		fingerprint: fingerprint,
		relayID:     relayID,
		reg:         registry.New(cfg.RegisterTTL()),
		routes:      route.New(cfg.RouteTTL()),
		hs:          ratelimit.New(cfg.Limits.HandshakePerSecondPerIP, cfg.Limits.HandshakeBurstPerIP),
		pkts:        ratelimit.New(cfg.Limits.PacketsPerSecondPerIP, cfg.Limits.PacketsBurstPerIP),
		conns:       make(map[*registry.Conn]struct{}),
		byIP:        make(map[string]int),
	}, nil
}

// Fingerprint returns the relay certificate fingerprint.
func (s *Server) Fingerprint() string { return s.fingerprint }

// Addr returns the bound listen address after Listen has been called.
func (s *Server) Addr() net.Addr { return s.addr }

// Listen binds the UDP socket and prepares the DTLS listener.
func (s *Server) Listen() error {
	addr, err := net.ResolveUDPAddr("udp", s.cfg.Listen)
	if err != nil {
		return fmt.Errorf("server: resolve %q: %w", s.cfg.Listen, err)
	}

	ln, err := dtls.ListenWithOptions("udp", addr,
		dtls.WithCertificates(s.cert),
		dtls.WithMTU(wire.MaxPacket),
		dtls.WithFlightInterval(500*time.Millisecond),
		dtls.WithOnConnectionAttempt(s.onConnectionAttempt),
	)
	if err != nil {
		return fmt.Errorf("server: listen %q: %w", s.cfg.Listen, err)
	}
	s.ln = ln
	s.addr = ln.Addr()
	return nil
}

// Serve accepts connections until Close is called.
func (s *Server) Serve() error {
	if s.ln == nil {
		return errors.New("server: Listen must be called first")
	}

	go s.sweep()

	for {
		conn, err := s.ln.Accept()
		if err != nil {
			if s.closed.Load() {
				return nil
			}
			// A failed handshake is not fatal; the next datagram starts over.
			continue
		}
		go s.handle(conn)
	}
}

// Close stops the listener and tears down every live connection.
func (s *Server) Close() error {
	var closeErr error
	s.closeOnce.Do(func() {
		s.closed.Store(true)
		if s.ln != nil {
			closeErr = s.ln.Close()
		}
		s.mu.Lock()
		for c := range s.conns {
			_ = c.Close()
		}
		s.mu.Unlock()
	})
	return closeErr
}

func (s *Server) sweep() {
	ticker := time.NewTicker(registrationGCInterval)
	defer ticker.Stop()

	for range ticker.C {
		if s.closed.Load() {
			return
		}
		if n := s.reg.GC(); n > 0 {
			s.log.Debug("expired registrations", "count", n)
		}
		if n := s.routes.GC(); n > 0 {
			s.log.Debug("expired routes", "count", n)
		}
		s.hs.GC(5 * time.Minute)
		s.pkts.GC(5 * time.Minute)
	}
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

func (s *Server) handle(c net.Conn) {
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
				s.handleLookup(dc, device, h, buf[:n])
			}
		case wire.TypeOpen:
			if registered {
				s.handleOpen(dc, device, h, buf[:n])
			}
		case wire.TypeOpenAck, wire.TypeData, wire.TypeReject:
			if registered {
				s.forward(device, h.ID, buf[:n])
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

func (s *Server) handleLookup(dc *registry.Conn, from [id.Size]byte, h wire.Header, packet []byte) {
	lookup, err := wire.ParseLookup(wire.Payload(packet))
	if err != nil {
		return
	}

	if _, ok := s.reg.Get(lookup.Target); ok {
		s.routes.Install(h.ID, from, lookup.Target)
		reply, err := wire.Build(wire.TypeFound, h.ID, 0, wire.Found{
			Target:  lookup.Target,
			RelayID: s.relayID,
			NextHop: s.relayID,
			Nonce:   lookup.Nonce,
		}.Marshal())
		if err == nil {
			_ = dc.WritePacket(reply)
		}
		return
	}

	reply, err := wire.Build(wire.TypeNotFound, h.ID, 0, wire.NotFound{
		Target: lookup.Target,
		Nonce:  lookup.Nonce,
	}.Marshal())
	if err == nil {
		_ = dc.WritePacket(reply)
	}
}

func (s *Server) handleOpen(dc *registry.Conn, from [id.Size]byte, h wire.Header, packet []byte) {
	open, err := wire.ParseOpen(wire.Payload(packet))
	if err != nil || open.Target == from {
		return
	}

	target, ok := s.reg.Get(open.Target)
	if !ok {
		return
	}

	s.routes.Install(h.ID, from, open.Target)
	_ = target.Conn.WritePacket(packet)
}

func (s *Server) forward(from [id.Size]byte, routeID uint64, packet []byte) {
	to, ok := s.routes.Other(routeID, from)
	if !ok {
		return
	}
	entry, ok := s.reg.Get(to)
	if !ok {
		return
	}
	_ = entry.Conn.WritePacket(packet)
}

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
