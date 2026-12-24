package killswitch

import (
	"strings"

	"google.golang.org/protobuf/proto"

	suryav1 "github.com/NagaRameshKB/surya/gen/go/surya/v1"
)

// Signature kinds (internal/registry/signing scheme).
const (
	SignKind     = "halt"
	SignKindBeat = "haltbeat"
)

// KV layout.
const (
	BucketRuns     = "surya_halt_runs"
	BucketAgents   = "surya_halt_agents"
	BucketGlobal   = "surya_halt_global"
	BucketLifts    = "surya_halt_lifts"
	KeyGlobal      = "state"
	SubjectBeat    = "surya.halt.heartbeat"
	runKeyPrefix   = "run."
	agentKeyPrefix = "agent."
	minConfirmers  = 2
	BootstrapIssue = "bootstrap"
)

// RunKey is the KV key (and State key) of a run: run.<tenant>.<env>.<run>.
func RunKey(tenantID, environmentID, runID string) string {
	if tenantID == "" || environmentID == "" || runID == "" {
		return ""
	}
	return runKeyPrefix + tenantID + "." + environmentID + "." + runID
}

// ApplyRun records a value seen on a run key. Any value, verified or not, halts that run: a
// run halt is terminal, so deletes are ignored and forged values fail safe.
func (s *State) ApplyRun(key string, raw []byte, deleted bool) {
	if !strings.HasPrefix(key, runKeyPrefix) || deleted {
		return
	}
	reason := "unverified halt value"
	if p, err := s.Verify(raw); err == nil && p.GetScope() == suryav1.HaltScope_HALT_SCOPE_RUN {
		reason = p.GetReason()
	}
	s.mu.Lock()
	s.runs[key] = reason
	s.cancelLocked(key, false, ErrRunHalted)
	s.mu.Unlock()
}

// ApplyGlobal records the global state value seen at KV revision rev. Only a verified,
// current RESUMED value with two distinct confirmers (or the configured bootstrap) lets work
// run.
//
// The controller writes every value with seq >= the revision it lands at (writeGlobal), so a
// value whose seq is below its revision is an old signed value written again: a replay. That
// check needs no memory of earlier values, so it also holds in a freshly started process,
// whose in-memory globalSeq is still 0.
func (s *State) ApplyGlobal(raw []byte, rev uint64, deleted bool) {
	ok := false
	var seq uint64
	if p, err := s.Verify(raw); err == nil && !deleted && p.GetScope() == suryav1.HaltScope_HALT_SCOPE_GLOBAL {
		seq = p.GetSeq()
		ok = p.GetAction() == suryav1.HaltAction_HALT_ACTION_RESUMED && confirmed(p)
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	if seq < rev || (seq != 0 && seq < s.globalSeq) {
		ok = false // replay of an older value
	}
	if seq > s.globalSeq {
		s.globalSeq = seq
	}
	if s.globalSeq == 0 {
		s.globalSeq = 1 // a value was seen: report "halted", not "never confirmed"
	}
	s.resumed = ok
	if !ok {
		s.cancelLocked("", true, ErrGlobalHalt)
	}
}

func confirmed(p *suryav1.HaltPayload) bool {
	if p.GetIssuedBy() == BootstrapIssue && p.GetSeq() == 1 {
		return true
	}
	seen := map[string]bool{}
	for _, c := range p.GetConfirmedBy() {
		if c != "" {
			seen[c] = true
		}
	}
	return len(seen) >= minConfirmers
}

// Beat records a heartbeat if it verifies.
func (s *State) Beat(raw []byte) bool {
	var sh suryav1.SignedHalt
	if proto.Unmarshal(raw, &sh) != nil || s.keys.Verify(sh.GetKeyId(), SignKindBeat, sh.GetPayload(), sh.GetSignature()) != nil {
		return false
	}
	var hb suryav1.Heartbeat
	if proto.Unmarshal(sh.GetPayload(), &hb) != nil {
		return false
	}
	now := s.now()
	age := now.UnixMilli() - hb.GetIssuedAtUnixMs()
	if age < -int64(s.maxSilence/1e6) || age > int64(s.maxSilence/1e6) {
		return false // stale or far-future heartbeats are replays
	}
	s.mu.Lock()
	s.lastBeat = now
	s.mu.Unlock()
	return true
}

// SetWatching records whether the KV watch is live; losing it halts everything.
func (s *State) SetWatching(live bool) {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.watching = live
	if !live {
		s.cancelLocked("", true, ErrNoHeartbeat)
	}
}

// Tick enforces heartbeat expiry; the Switch calls it every 100 ms.
func (s *State) Tick() {
	s.mu.Lock()
	defer s.mu.Unlock()
	if err := s.globalErr(); err != nil {
		s.cancelLocked("", true, err)
	}
}
