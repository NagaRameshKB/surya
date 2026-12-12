package llmgw

import (
	"sync"
	"time"
)

// BreakerState is the circuit state of one model endpoint.
type BreakerState int

// Breaker states.
const (
	Closed BreakerState = iota
	Open
	HalfOpen
)

// Breaker opens after Threshold consecutive failures, rejects calls for Cooldown, then lets a
// single probe through (half-open). A successful probe closes it; a failed one re-opens it.
type Breaker struct {
	Threshold int
	Cooldown  time.Duration
	Now       func() time.Time

	mu       sync.Mutex
	state    BreakerState
	failures int
	openedAt time.Time
	probing  bool
}

// NewBreaker returns a breaker with production defaults.
func NewBreaker() *Breaker {
	return &Breaker{Threshold: 5, Cooldown: 30 * time.Second, Now: time.Now}
}

// Allow reports whether a call may proceed. In half-open state only one probe is admitted.
func (b *Breaker) Allow() bool {
	b.mu.Lock()
	defer b.mu.Unlock()
	switch b.state {
	case Open:
		if b.Now().Sub(b.openedAt) < b.Cooldown {
			return false
		}
		b.state, b.probing = HalfOpen, true
		return true
	case HalfOpen:
		if b.probing {
			return false
		}
		b.probing = true
		return true
	}
	return true
}

// Success records a successful call.
func (b *Breaker) Success() {
	b.mu.Lock()
	defer b.mu.Unlock()
	b.state, b.failures, b.probing = Closed, 0, false
}

// Failure records a failed call.
func (b *Breaker) Failure() {
	b.mu.Lock()
	defer b.mu.Unlock()
	b.failures++
	if b.state == HalfOpen || b.failures >= b.Threshold {
		b.state, b.openedAt, b.probing = Open, b.Now(), false
	}
}

// State returns the current state (for metrics and tests).
func (b *Breaker) State() BreakerState {
	b.mu.Lock()
	defer b.mu.Unlock()
	return b.state
}
