// Package registry tracks which devices are currently reachable on this relay.
//
// Entries live in memory only and expire unless refreshed by KEEPALIVE.
package registry

import (
	"net"
	"sync"
	"time"

	"atomnet/internal/id"
)

// writeTimeout bounds one write so a wedged DTLS connection cannot block the
// forwarding path indefinitely.
const writeTimeout = 5 * time.Second

// Conn wraps a DTLS connection so that concurrent writers are serialised and
// the device bound to the connection is available to the forwarding path.
type Conn struct {
	net.Conn

	mu     sync.Mutex
	device [id.Size]byte
}

// NewConn wraps c.
func NewConn(c net.Conn) *Conn {
	return &Conn{Conn: c}
}

// SetDevice binds the connection to a device identifier.
func (c *Conn) SetDevice(v [id.Size]byte) {
	c.mu.Lock()
	c.device = v
	c.mu.Unlock()
}

// Device returns the bound device identifier, or the zero value.
func (c *Conn) Device() [id.Size]byte {
	c.mu.Lock()
	defer c.mu.Unlock()
	return c.device
}

// WritePacket sends one datagram. DTLS requires the application to keep each
// write within the MTU, which callers enforce.
func (c *Conn) WritePacket(b []byte) error {
	c.mu.Lock()
	defer c.mu.Unlock()
	_ = c.Conn.SetWriteDeadline(time.Now().Add(writeTimeout))
	_, err := c.Conn.Write(b)
	return err
}

// Entry is one registered device.
type Entry struct {
	Device   [id.Size]byte
	EdPub    [32]byte
	XPub     [32]byte
	Conn     *Conn
	Remote   string
	LastSeen time.Time
}

// Registry is a concurrent map of device id to entry.
type Registry struct {
	mu  sync.RWMutex
	m   map[[id.Size]byte]*Entry
	ttl time.Duration
	now func() time.Time
}

// New creates a registry whose entries expire after ttl.
func New(ttl time.Duration) *Registry {
	return &Registry{
		m:   make(map[[id.Size]byte]*Entry),
		ttl: ttl,
		now: time.Now,
	}
}

// Register inserts e and returns a connection that was displaced, if any.
func (r *Registry) Register(e *Entry) *Conn {
	r.mu.Lock()
	old := r.m[e.Device]
	e.LastSeen = r.now()
	r.m[e.Device] = e
	r.mu.Unlock()

	if old != nil && old.Conn != e.Conn {
		return old.Conn
	}
	return nil
}

// Touch refreshes an entry if it still belongs to c.
func (r *Registry) Touch(dev [id.Size]byte, c *Conn) bool {
	r.mu.Lock()
	defer r.mu.Unlock()

	e, ok := r.m[dev]
	if !ok || e.Conn != c {
		return false
	}
	e.LastSeen = r.now()
	return true
}

// Refresh re-inserts e if its device is absent, or refreshes it when it is
// still bound to e.Conn. It refuses to displace another connection. This lets
// a live, already-authenticated connection recover after its entry was
// collected for missing a keepalive window.
func (r *Registry) Refresh(e *Entry) bool {
	r.mu.Lock()
	defer r.mu.Unlock()

	if cur, ok := r.m[e.Device]; ok && cur.Conn != e.Conn {
		return false
	}
	e.LastSeen = r.now()
	r.m[e.Device] = e
	return true
}

// Get returns the live entry for dev.
func (r *Registry) Get(dev [id.Size]byte) (*Entry, bool) {
	r.mu.RLock()
	defer r.mu.RUnlock()

	e, ok := r.m[dev]
	if !ok {
		return nil, false
	}
	if r.now().Sub(e.LastSeen) > r.ttl {
		return nil, false
	}
	return e, true
}

// Remove deletes dev if it is still bound to c.
func (r *Registry) Remove(dev [id.Size]byte, c *Conn) {
	r.mu.Lock()
	defer r.mu.Unlock()

	if e, ok := r.m[dev]; ok && e.Conn == c {
		delete(r.m, dev)
	}
}

// Len reports the number of entries, including expired ones not yet collected.
func (r *Registry) Len() int {
	r.mu.RLock()
	defer r.mu.RUnlock()
	return len(r.m)
}

// GC removes expired entries and returns how many were dropped.
func (r *Registry) GC() int {
	r.mu.Lock()
	defer r.mu.Unlock()

	now := r.now()
	removed := 0
	for dev, e := range r.m {
		if now.Sub(e.LastSeen) > r.ttl {
			delete(r.m, dev)
			removed++
		}
	}
	return removed
}
