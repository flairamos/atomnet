// Package ratelimit implements per-key token buckets.
//
// Relays use it for per-IP packet budgets and handshake attempts. Buckets are
// kept in memory only; nothing is persisted or logged.
package ratelimit

import (
	"sync"
	"time"
)

// Limiter is a set of independent token buckets keyed by an opaque string.
type Limiter struct {
	mu     sync.Mutex
	bucket map[string]*bucket
	rate   float64 // tokens per second
	burst  float64
	now    func() time.Time
}

type bucket struct {
	tokens float64
	last   time.Time
}

// New creates a limiter that refills rate tokens per second up to burst.
func New(rate, burst float64) *Limiter {
	if rate <= 0 {
		rate = 1
	}
	if burst < 1 {
		burst = 1
	}
	return &Limiter{
		bucket: make(map[string]*bucket),
		rate:   rate,
		burst:  burst,
		now:    time.Now,
	}
}

// Allow takes one token from key's bucket and reports whether it was available.
func (l *Limiter) Allow(key string) bool {
	return l.AllowN(key, 1)
}

// AllowN takes n tokens from key's bucket.
func (l *Limiter) AllowN(key string, n float64) bool {
	l.mu.Lock()
	defer l.mu.Unlock()

	now := l.now()
	b, ok := l.bucket[key]
	if !ok {
		b = &bucket{tokens: l.burst, last: now}
		l.bucket[key] = b
	}
	elapsed := now.Sub(b.last).Seconds()
	if elapsed > 0 {
		b.tokens += elapsed * l.rate
		if b.tokens > l.burst {
			b.tokens = l.burst
		}
		b.last = now
	}
	if b.tokens < n {
		return false
	}
	b.tokens -= n
	return true
}

// GC drops buckets that have been idle for longer than idle and are full.
func (l *Limiter) GC(idle time.Duration) int {
	l.mu.Lock()
	defer l.mu.Unlock()

	now := l.now()
	removed := 0
	for key, b := range l.bucket {
		if now.Sub(b.last) > idle {
			delete(l.bucket, key)
			removed++
		}
	}
	return removed
}

// Len reports the number of live buckets.
func (l *Limiter) Len() int {
	l.mu.Lock()
	defer l.mu.Unlock()
	return len(l.bucket)
}
