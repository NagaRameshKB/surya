package killswitch

import (
	"context"
	"errors"
	"sync"
	"time"

	"google.golang.org/protobuf/proto"

	suryav1 "github.com/NagaRameshKB/surya/gen/go/surya/v1"
	"github.com/NagaRameshKB/surya/internal/registry/signing"
)

// Errors returned by Halted and carried as the cancellation cause of bound contexts.
var (
	ErrHalted             = errors.New("killswitch: halted")
	ErrGlobalHalt         = errors.Join(ErrHalted, errors.New("platform-wide halt in force"))
	ErrRunHalted    error = scopedHalt{errors.Join(ErrHalted, errors.New("run halted")), ScopeRun}
	ErrAgentHalted  error = scopedHalt{errors.Join(ErrHalted, errors.New("agent stopped")), ScopeAgent}
	ErrNoHeartbeat        = errors.Join(ErrHalted, errors.New("kill-switch heartbeat lost (fail closed)"))
	ErrNotConfirmed       = errors.Join(ErrHalted, errors.New("no verified RESUMED state (fail closed)"))
	errWatchClosed        = errors.New("killswitch: watch closed")
)

// scopedHalt marks the halt of one run or one agent, so gateways can tell clients that this run
// is over (scope "run") or the agent is stopped ("agent") rather than the platform being paused
// (docs/design/client-adapters.md, G5).
type scopedHalt struct {
	error
	scope string
}

func (e scopedHalt) Unwrap() error { return e.error }

// HaltScope is "run" or "agent". Every other halt error is platform-wide.
func (e scopedHalt) HaltScope() string { return e.scope }

// Halt scopes as clients see them.
const (
	ScopeRun      = "run"
	ScopeAgent    = "agent"
	ScopePlatform = "platform"
)

// Scope returns the scope of a halt error: "run", "agent" or "platform". It
// relies only on the HaltScope method, so callers need not import this package.
func Scope(err error) string {
	var s interface{ HaltScope() string }
	if errors.As(err, &s) {
		return s.HaltScope()
	}
	return ScopePlatform
}

// State is the in-memory halt view of one process. Every read is a map lookup under a read
// lock; nothing here touches the network or Postgres.
type State struct {
	keys       signing.Keyring
	now        func() time.Time
	maxSilence time.Duration

	mu        sync.RWMutex
	resumed   bool   // a verified, current RESUMED global value is held
	globalSeq uint64 // highest accepted global seq (replays are older)
	lastBeat  time.Time
	watching  bool
	runs      map[string]string    // run key -> reason
	agents    map[string]AgentHalt // agent key -> stop in force
	nextID    uint64
	waiters   map[string]map[uint64]context.CancelCauseFunc // run or agent key -> bound contexts
	synced    bool                                          // latched by Synced
}

// NewState starts halted: it needs a verified RESUMED value, a live watch and a heartbeat.
func NewState(keys signing.Keyring, maxSilence time.Duration, now func() time.Time) *State {
	if now == nil {
		now = time.Now
	}
	if maxSilence <= 0 {
		maxSilence = time.Second
	}
	return &State{
		keys: keys, now: now, maxSilence: maxSilence,
		runs: map[string]string{}, agents: map[string]AgentHalt{}, waiters: map[string]map[uint64]context.CancelCauseFunc{},
	}
}

// globalErr reports why the platform is halted, or nil. Callers hold mu.
func (s *State) globalErr() error {
	switch {
	case !s.watching || s.now().Sub(s.lastBeat) > s.maxSilence:
		return ErrNoHeartbeat
	case !s.resumed:
		if s.globalSeq == 0 {
			return ErrNotConfirmed
		}
		return ErrGlobalHalt
	}
	return nil
}

// Synced reports whether this process has once had a live watch, a signed global value and a
// heartbeat, halted or not. It latches: a pod scaled up under load is not ready (/readyz)
// until it knows the halt state, but a later global halt or NATS outage never makes every
// pod unready, which would take the console an operator needs to lift the halt off the
// Service. Those states are enforced by Check (fail closed), not by readiness.
func (s *State) Synced() bool {
	s.mu.Lock()
	defer s.mu.Unlock()
	if !s.synced && s.watching && s.globalSeq > 0 && !s.lastBeat.IsZero() {
		s.synced = true
	}
	return s.synced
}

// stoppedErr reports whether key, a run or agent key ("" for none), is halted. Callers hold mu.
func (s *State) stoppedErr(key string) error {
	if _, ok := s.runs[key]; ok && key != "" {
		return ErrRunHalted
	}
	if _, ok := s.agents[key]; ok && key != "" {
		return ErrAgentHalted
	}
	return nil
}

// Check returns nil only when neither the platform nor key, a run or agent key ("" for none),
// is halted.
func (s *State) Check(key string) error {
	s.mu.RLock()
	defer s.mu.RUnlock()
	if err := s.globalErr(); err != nil {
		return err
	}
	return s.stoppedErr(key)
}

// Bind returns a context cancelled (cause = a halt error) as soon as key or the platform
// is halted. The returned stop releases the registration; it must be called.
func (s *State) Bind(ctx context.Context, key string) (context.Context, context.CancelFunc) {
	cctx, cancel := context.WithCancelCause(ctx)
	s.mu.Lock()
	err := s.globalErr()
	if err == nil {
		err = s.stoppedErr(key)
	}
	if err != nil {
		s.mu.Unlock()
		cancel(err)
		return cctx, func() {}
	}
	s.nextID++
	id := s.nextID
	if s.waiters[key] == nil {
		s.waiters[key] = map[uint64]context.CancelCauseFunc{}
	}
	s.waiters[key][id] = cancel
	s.mu.Unlock()
	return cctx, func() {
		s.mu.Lock()
		delete(s.waiters[key], id)
		if len(s.waiters[key]) == 0 {
			delete(s.waiters, key)
		}
		s.mu.Unlock()
		cancel(context.Canceled)
	}
}

// cancelLocked cancels the waiters of one key, or of every key when all is true.
func (s *State) cancelLocked(key string, all bool, cause error) {
	for k, ws := range s.waiters {
		if !all && k != key {
			continue
		}
		for _, c := range ws {
			c(cause)
		}
		delete(s.waiters, k)
	}
}

// Verify decodes and checks a signed value; any failure returns an error.
func (s *State) Verify(raw []byte) (*suryav1.HaltPayload, error) {
	var sh suryav1.SignedHalt
	if err := proto.Unmarshal(raw, &sh); err != nil {
		return nil, err
	}
	if err := s.keys.Verify(sh.GetKeyId(), SignKind, sh.GetPayload(), sh.GetSignature()); err != nil {
		return nil, err
	}
	var p suryav1.HaltPayload
	if err := proto.Unmarshal(sh.GetPayload(), &p); err != nil {
		return nil, err
	}
	return &p, nil
}
