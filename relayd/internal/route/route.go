// Package route pins a session to a route identifier.
//
// A route has two sides. A side is either a local device or a peer relay, so
// the same table serves both single relay and federated paths.
package route

import (
	"sync"
	"time"

	"atomnet/internal/id"
)

// Side is one end of a route.
type Side struct {
	Device [id.Size]byte
	Peer   [32]byte
	IsPeer bool
}

// DeviceSide builds a side for a locally attached device.
func DeviceSide(device [id.Size]byte) Side {
	return Side{Device: device}
}

// PeerSide builds a side for a peer relay identified by certificate digest.
func PeerSide(peer [32]byte) Side {
	return Side{Peer: peer, IsPeer: true}
}

// Entry maps one identifier to two sides.
type Entry struct {
	A       Side
	B       Side
	Expires time.Time
}

// Table is a concurrent route map.
type Table struct {
	mu  sync.Mutex
	m   map[uint64]*Entry
	ttl time.Duration
	max int
	now func() time.Time
}

// New creates a table whose entries live for ttl after the last use.
// maxEntries bounds the table size; values <= 0 mean unbounded.
func New(ttl time.Duration, maxEntries int) *Table {
	return &Table{
		m:   make(map[uint64]*Entry),
		ttl: ttl,
		max: maxEntries,
		now: time.Now,
	}
}

// Install creates or refreshes the route between a and b. It reports false when
// the identifier is already pinned to a different pair or when the table is
// full, so a stale or forged message cannot silently re-point a live session.
func (t *Table) Install(routeID uint64, a, b Side) bool {
	t.mu.Lock()
	defer t.mu.Unlock()

	now := t.now()
	if e, ok := t.m[routeID]; ok {
		if !now.After(e.Expires) {
			if !samePair(e, a, b) {
				return false
			}
		} else {
			delete(t.m, routeID)
		}
	}
	if t.max > 0 && len(t.m) >= t.max {
		t.expireLocked(now)
		if len(t.m) >= t.max {
			return false
		}
	}

	t.m[routeID] = &Entry{A: a, B: b, Expires: now.Add(t.ttl)}
	return true
}

func samePair(e *Entry, a, b Side) bool {
	return (e.A == a && e.B == b) || (e.A == b && e.B == a)
}

// Other returns the peer of from on the route and refreshes its expiry.
func (t *Table) Other(routeID uint64, from Side) (Side, bool) {
	t.mu.Lock()
	defer t.mu.Unlock()

	var zero Side
	e, ok := t.m[routeID]
	if !ok {
		return zero, false
	}
	now := t.now()
	if now.After(e.Expires) {
		delete(t.m, routeID)
		return zero, false
	}

	var to Side
	switch from {
	case e.A:
		to = e.B
	case e.B:
		to = e.A
	default:
		return zero, false
	}
	e.Expires = now.Add(t.ttl)
	return to, true
}

// Remove deletes a route.
func (t *Table) Remove(routeID uint64) {
	t.mu.Lock()
	delete(t.m, routeID)
	t.mu.Unlock()
}

// Len reports the number of routes, including expired ones not yet collected.
func (t *Table) Len() int {
	t.mu.Lock()
	defer t.mu.Unlock()
	return len(t.m)
}

// GC removes expired routes.
func (t *Table) GC() int {
	t.mu.Lock()
	defer t.mu.Unlock()
	return t.expireLocked(t.now())
}

// expireLocked drops expired entries. Callers must hold t.mu.
func (t *Table) expireLocked(now time.Time) int {
	removed := 0
	for id, e := range t.m {
		if now.After(e.Expires) {
			delete(t.m, id)
			removed++
		}
	}
	return removed
}
