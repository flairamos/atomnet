// Package route pins a two-party session to a route identifier.
//
// A route is installed when a LOOKUP succeeds or when an OPEN arrives. Data
// packets carry only the route identifier, so routing metadata never reaches
// the endpoints.
package route

import (
	"sync"
	"time"

	"atomnet/internal/id"
)

// Entry maps one identifier to two device identifiers.
type Entry struct {
	A       [id.Size]byte
	B       [id.Size]byte
	Expires time.Time
}

// Table is a concurrent route map.
type Table struct {
	mu  sync.Mutex
	m   map[uint64]*Entry
	ttl time.Duration
	now func() time.Time
}

// New creates a table whose entries live for ttl after the last use.
func New(ttl time.Duration) *Table {
	return &Table{
		m:   make(map[uint64]*Entry),
		ttl: ttl,
		now: time.Now,
	}
}

// Install creates or refreshes the route between a and b.
func (t *Table) Install(routeID uint64, a, b [id.Size]byte) {
	t.mu.Lock()
	defer t.mu.Unlock()

	t.m[routeID] = &Entry{A: a, B: b, Expires: t.now().Add(t.ttl)}
}

// Other returns the peer of from on the route and refreshes its expiry.
func (t *Table) Other(routeID uint64, from [id.Size]byte) ([id.Size]byte, bool) {
	t.mu.Lock()
	defer t.mu.Unlock()

	var zero [id.Size]byte
	e, ok := t.m[routeID]
	if !ok {
		return zero, false
	}
	now := t.now()
	if now.After(e.Expires) {
		delete(t.m, routeID)
		return zero, false
	}

	var to [id.Size]byte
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

	now := t.now()
	removed := 0
	for id, e := range t.m {
		if now.After(e.Expires) {
			delete(t.m, id)
			removed++
		}
	}
	return removed
}
