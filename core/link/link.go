// Package link dials a relay over DTLS with a pinned certificate fingerprint.
package link

import (
	"context"
	"errors"
	"fmt"
	"net"
	"sync"
	"time"

	"github.com/pion/dtls/v3"

	"atomnet/internal/certs"
	"atomnet/internal/wire"
)

const (
	dialTimeout  = 10 * time.Second
	writeTimeout = 5 * time.Second
)

// Link is one DTLS connection to a relay.
type Link struct {
	conn *dtls.Conn

	mu     sync.Mutex
	closed bool
}

// Dial connects to addr (host:port), verifies the relay certificate against
// fingerprint, and completes the DTLS handshake.
func Dial(ctx context.Context, addr, fingerprint string) (*Link, error) {
	if fingerprint == "" {
		return nil, errors.New("link: relay fingerprint is required")
	}
	raddr, err := net.ResolveUDPAddr("udp", addr)
	if err != nil {
		return nil, fmt.Errorf("link: resolve %q: %w", addr, err)
	}

	conn, err := dtls.Dial("udp", raddr, &dtls.Config{
		InsecureSkipVerify:    true,
		VerifyPeerCertificate: certs.VerifyPinned(fingerprint),
		MTU:                   wire.MaxPacket,
	})
	if err != nil {
		return nil, fmt.Errorf("link: dial %q: %w", addr, err)
	}

	handshakeCtx, cancel := context.WithTimeout(ctx, dialTimeout)
	defer cancel()
	if err := conn.HandshakeContext(handshakeCtx); err != nil {
		_ = conn.Close()
		return nil, fmt.Errorf("link: handshake with %q: %w", addr, err)
	}

	return &Link{conn: conn}, nil
}

// Send writes one datagram.
func (l *Link) Send(packet []byte) error {
	l.mu.Lock()
	defer l.mu.Unlock()
	if l.closed {
		return errors.New("link: closed")
	}
	if err := l.conn.SetWriteDeadline(time.Now().Add(writeTimeout)); err != nil {
		return err
	}
	_, err := l.conn.Write(packet)
	return err
}

// Recv reads one datagram into buf.
func (l *Link) Recv(buf []byte) (int, error) {
	return l.conn.Read(buf)
}

// RecvWithDeadline reads one datagram, temporarily extending the deadline.
func (l *Link) RecvWithDeadline(buf []byte, timeout time.Duration) (int, error) {
	if err := l.conn.SetReadDeadline(time.Now().Add(timeout)); err != nil {
		return 0, err
	}
	return l.conn.Read(buf)
}

// RemoteAddr returns the relay address.
func (l *Link) RemoteAddr() net.Addr { return l.conn.RemoteAddr() }

// Close closes the connection.
func (l *Link) Close() error {
	l.mu.Lock()
	if l.closed {
		l.mu.Unlock()
		return nil
	}
	l.closed = true
	l.mu.Unlock()
	return l.conn.Close()
}
