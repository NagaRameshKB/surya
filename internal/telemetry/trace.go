package telemetry

import (
	"context"
	"crypto/rand"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"math"
	"sync/atomic"
	"time"
	"unicode/utf8"

	"github.com/jackc/pgx/v5"
	"google.golang.org/protobuf/types/known/timestamppb"

	suryav1 "github.com/NagaRameshKB/surya/gen/go/surya/v1"
	"github.com/NagaRameshKB/surya/internal/tenancy"
)

// Decision kinds recorded per run (Rule 17).
const (
	KindPlan   = "plan"
	KindGuard  = "guard"
	KindTool   = "tool"
	KindAnswer = "answer"
	KindState  = "state"
)

// Size limits: traces are explanations, not transcripts.
const (
	MaxSummaryRunes = 2000
	MaxActionRunes  = 500
	MaxOptions      = 16
	MaxOptionRunes  = 200
	MaxChecks       = 16
)

// ErrInvalidDecision rejects a decision without a run, agent or known kind.
var ErrInvalidDecision = errors.New("telemetry: invalid decision")

// Check is one policy check behind a decision (prompt_signature, intent_sentinel, …).
type Check struct {
	Name   string `json:"name"`
	Passed bool   `json:"passed"`
	Detail string `json:"detail,omitempty"`
}

// Decision is what a component reports; Record redacts and bounds it.
type Decision struct {
	Kind       string
	RunID      string
	Agent      string
	Summary    string
	Options    []string
	Action     string
	Confidence float64
	Checks     []Check
	Trust      suryav1.TrustLevel
}

// Exporter receives redacted events; Export must not block (drop rather than wait).
type Exporter interface {
	Export(ev *suryav1.TraceEvent)
}

// Recorder stores redacted decisions in surya.trace_events (env-scoped, insert-only) and
// hands them to an optional exporter and live-stream notifier.
type Recorder struct {
	DB     tenancy.Beginner
	Export Exporter                                   // nil: storage only (air-gap default)
	Notify func(context.Context, *suryav1.TraceEvent) // nil: no live stream
	Now    func() time.Time
	stored atomic.Int64
}

// Stored reports how many events were stored (tests and metrics).
func (r *Recorder) Stored() int64 { return r.stored.Load() }

// Record redacts d, stores it in the caller's scope and then exports it. A storage failure is
// returned (the trace is part of the run's record); export never fails the caller.
func (r *Recorder) Record(ctx context.Context, d Decision) (*suryav1.TraceEvent, error) {
	p, err := tenancy.From(ctx)
	if err != nil {
		return nil, err
	}
	if d.RunID == "" || d.Agent == "" || !validKind(d.Kind) {
		return nil, ErrInvalidDecision
	}
	ev := Build(p, d, r.now())
	opts, _ := json.Marshal(append([]string{}, ev.GetConsideredOptions()...))
	checks, _ := json.Marshal(checksOf(ev))
	err = tenancy.WithTx(ctx, r.DB, func(tx pgx.Tx) error {
		_, err := tx.Exec(ctx, `INSERT INTO surya.trace_events (tenant_id, environment_id, trace_id, span_id,
			run_id, agent, kind, reasoning_summary, considered_options, selected_action, confidence,
			policy_checks, input_trust, occurred_at) VALUES ($1, $2, $3, $4, $5, $6, $7, $8, $9, $10, $11, $12, $13, $14)`,
			p.TenantID, p.EnvironmentID, ev.GetTraceId(), ev.GetSpanId(), ev.GetRunId(), ev.GetAgent(),
			ev.GetDecisionKind(), ev.GetReasoningSummary(), string(opts), ev.GetSelectedAction(),
			ev.GetConfidence(), string(checks), ev.GetInputTrust().String(), ev.GetOccurredAt().AsTime())
		return err
	})
	if err != nil {
		return nil, err
	}
	r.stored.Add(1)
	if r.Export != nil {
		r.Export.Export(ev)
	}
	if r.Notify != nil {
		r.Notify(ctx, ev)
	}
	return ev, nil
}

// Build turns a decision into a redacted, bounded TraceEvent for principal p.
func Build(p tenancy.Principal, d Decision, now time.Time) *suryav1.TraceEvent {
	ev := &suryav1.TraceEvent{
		TraceId: TraceID(p.TenantID, p.EnvironmentID, d.RunID), SpanId: spanID(),
		Scope:            &suryav1.Scope{TenantId: p.TenantID, EnvironmentId: p.EnvironmentID},
		RunId:            d.RunID,
		Agent:            d.Agent,
		OccurredAt:       timestamppb.New(now),
		ReasoningSummary: clip(Redact(d.Summary), MaxSummaryRunes),
		SelectedAction:   clip(Redact(d.Action), MaxActionRunes),
		Confidence:       clamp01(d.Confidence),
		InputTrust:       d.Trust,
		Redacted:         true,
		DecisionKind:     d.Kind,
	}
	for i, o := range d.Options {
		if i == MaxOptions {
			break
		}
		ev.ConsideredOptions = append(ev.ConsideredOptions, clip(Redact(o), MaxOptionRunes))
	}
	for i, c := range d.Checks {
		if i == MaxChecks {
			break
		}
		ev.PolicyChecks = append(ev.PolicyChecks, &suryav1.PolicyCheck{
			Name: clip(c.Name, 64), Passed: c.Passed, Detail: clip(Redact(c.Detail), MaxOptionRunes),
		})
	}
	return ev
}

// TraceID is stable per run so that every decision of a run is one OTel trace.
func TraceID(tenant, env, run string) string {
	h := sha256.Sum256([]byte(tenant + "\x00" + env + "\x00" + run))
	return hex.EncodeToString(h[:16])
}

func spanID() string {
	var b [8]byte
	_, _ = rand.Read(b[:])
	return hex.EncodeToString(b[:])
}

func checksOf(ev *suryav1.TraceEvent) []Check {
	out := make([]Check, 0, len(ev.GetPolicyChecks()))
	for _, c := range ev.GetPolicyChecks() {
		out = append(out, Check{Name: c.GetName(), Passed: c.GetPassed(), Detail: c.GetDetail()})
	}
	return out
}

func validKind(k string) bool {
	switch k {
	case KindPlan, KindGuard, KindTool, KindAnswer, KindState:
		return true
	}
	return false
}

func clip(s string, n int) string {
	if utf8.RuneCountInString(s) <= n {
		return s
	}
	r := []rune(s)
	return string(r[:n-1]) + "…"
}

func clamp01(f float64) float64 {
	if math.IsNaN(f) || f < 0 {
		return 0
	}
	return math.Min(f, 1)
}

func (r *Recorder) now() time.Time {
	if r.Now != nil {
		return r.Now().UTC()
	}
	return time.Now().UTC()
}
