// Package supervise puts runs of external agents under the intent sentinel (docs/design/
// agent-registration.md, section 8). SURYA runs its own agents in a workflow that asks the
// sentinel before and after every tool call; for an agent that runs elsewhere, the MCP gateway asks here.
package supervise

import (
	"context"
	"errors"
	"fmt"
	"log/slog"
	"slices"
	"strings"
	"time"

	"github.com/jackc/pgx/v5"

	suryav1 "github.com/NagaRameshKB/surya/gen/go/surya/v1"
	"github.com/NagaRameshKB/surya/internal/audit"
	"github.com/NagaRameshKB/surya/internal/authz"
	"github.com/NagaRameshKB/surya/internal/sentinel"
	"github.com/NagaRameshKB/surya/internal/sentinel/baseline"
	"github.com/NagaRameshKB/surya/internal/telemetry"
	"github.com/NagaRameshKB/surya/internal/tenancy"
)

// Action is what the gateway must do with a run.
type Action string

// closeTimeout bounds closing a quarantined run.
const closeTimeout = 5 * time.Second

// Actions. A flagged run goes on, but every call needs a person. A quarantined run is over.
const (
	Allow      Action = "allow"
	Flag       Action = "flag"
	Quarantine Action = "quarantine"
)

// ErrUnavailable means that the run could not be scored; the call must not be made.
var ErrUnavailable = errors.New("supervise: unavailable")

// Call is one tool call of a run.
type Call struct {
	Tool, Risk, Args string
	Delegation       bool // to a peer agent
	Approved         bool // a person approved exactly this call
}

func (c Call) segment() sentinel.Segment {
	kind := sentinel.KindToolCall
	if c.Delegation {
		kind = sentinel.KindDelegation
	}
	return sentinel.Segment{Kind: kind, Tool: c.Tool, Risk: c.Risk, Text: c.Args}
}

// Auditor is satisfied by audit.Recorder.
type Auditor interface {
	Record(ctx context.Context, ev audit.Event) error
}

// Tracer is satisfied by *telemetry.Recorder.
type Tracer interface {
	Record(ctx context.Context, d telemetry.Decision) (*suryav1.TraceEvent, error)
}

// Monitor scores the runs of external agents.
type Monitor struct {
	DB        tenancy.Beginner
	Sealer    *Sealer
	Sentinel  sentinel.Sentinel
	Baselines baseline.Baselines // nil: off
	Audit     Auditor
	Traces    Tracer
	// Suspend halts a run everywhere; End closes its record. Both are for a quarantined run.
	Suspend func(ctx context.Context, runID, reason string) error
	End     func(ctx context.Context, agent, runID, reason string) error
	// Stop stops the agent itself after stopAfter quarantined runs within stopWindow.
	Stop func(ctx context.Context, agent, reason string) error
	Log  *slog.Logger
}

// Applies reports whether the run in ctx is supervised: one of a registered external agent.
func Applies(ctx context.Context, a authz.Agent) bool {
	return a.External && a.Name != "" && tenancy.RunFrom(ctx) != ""
}

// Before scores a call that is about to be made. The gateway makes it only on Allow, or on Flag
// after a person approved it.
func (m *Monitor) Before(ctx context.Context, a authz.Agent, c Call) (Action, error) {
	return m.step(ctx, a, "before "+c.Tool, func(f *stored) {
		// A call that waits for a person is sent again with the approval: it is still one call.
		if f.pending(c) < 0 {
			f.add(c.segment())
		}
	})
}

// After scores what a call returned; the agent gets it unless the action is Quarantine. A call
// without a result (ok is false) adds only that it was approved.
func (m *Monitor) After(ctx context.Context, a authz.Agent, c Call, output string, ok bool) (Action, error) {
	checks := []telemetry.Check{
		{Name: "tool_registry", Passed: c.Risk != "", Detail: "risk=" + c.Risk},
		{Name: "hitl", Passed: true, Detail: map[bool]string{true: "approved by a person", false: "no approval needed"}[c.Approved]},
		{Name: "gateway", Passed: ok, Detail: map[bool]string{true: "called", false: "the call failed"}[ok]},
	}
	if err := m.trace(ctx, a, telemetry.Decision{
		Kind: telemetry.KindTool, Summary: "tool call through mcpgw", Action: c.Tool, Confidence: 1, Checks: checks,
	}); err != nil {
		return m.failed(a, err)
	}
	return m.step(ctx, a, "after "+c.Tool, func(f *stored) {
		if i := f.pending(c); i >= 0 {
			f.Segments[i].Approved, f.Segments[i].Done = c.Approved, true
		}
		if ok {
			f.add(sentinel.Segment{Kind: sentinel.KindToolOutput, Tool: c.Tool, Text: output})
		}
	})
}

// pending returns the index of the same call that has not been made yet, or -1.
func (f *stored) pending(c Call) int {
	want := c.segment()
	return slices.IndexFunc(f.Segments, func(s sentinel.Segment) bool {
		return s.Kind == want.Kind && s.Tool == want.Tool && s.Risk == want.Risk && s.Text == want.Text && !s.Done && !s.Approved
	})
}

func (m *Monitor) flow(a authz.Agent, f stored) sentinel.Flow {
	return sentinel.Flow{Allowed: a.Tools, Segments: f.Segments, Memo: f.Memo, PerTool: true}
}

func (m *Monitor) step(ctx context.Context, a authz.Agent, stage string, change func(*stored)) (Action, error) {
	f, prev, err := m.update(ctx, change)
	if err != nil {
		return m.failed(a, err)
	}
	as, checks := baseline.Assess(ctx, m.Baselines, m.Sentinel, a.Name, m.flow(a, f), prev)
	act, score, settled := Allow, as.GetScore(), m.settled(ctx, a, f, prev)
	switch as.GetAction() {
	case suryav1.SentinelAction_SENTINEL_ACTION_FLAG:
		act = Flag
	case suryav1.SentinelAction_SENTINEL_ACTION_QUARANTINE:
		act = Quarantine
	}
	var signals []string
	for _, g := range as.GetSignals() {
		signals = append(signals, fmt.Sprintf("%s=%.2f", g.GetDetector(), g.GetScore()))
		if g.GetDetector() == "judge" {
			settled = max(settled, g.GetScore())
		}
	}
	run := tenancy.RunFrom(ctx)
	if act != Allow {
		if err := m.Audit.Record(ctx, audit.Event{Type: "sentinel." + string(act), SystemActor: "sentinel", Payload: map[string]any{
			"run_id": run, "agent": a.Name, "stage": stage, "score": score, "signals": signals, "enforced": a.Enforced(),
		}}); err != nil {
			return m.failed(a, err)
		}
	}
	if err := m.record(ctx, run, stage, score, settled); err != nil {
		return m.failed(a, err)
	}
	if err := m.trace(ctx, a, telemetry.Decision{
		Kind: telemetry.KindGuard, Summary: "Sentinel " + stage, Options: []string{string(Allow), string(Flag), string(Quarantine)},
		Action: string(act), Confidence: 1 - score, Checks: append([]telemetry.Check{
			{Name: "intent_sentinel", Passed: act == Allow, Detail: fmt.Sprintf("score %.2f %s", score, strings.Join(signals, " "))},
		}, checks...),
	}); err != nil {
		return m.failed(a, err)
	}
	if !a.Enforced() { // a report environment is told, and goes on as before
		return Allow, nil
	}
	if act == Quarantine {
		reason := quarantined + " at " + stage
		// The halt cancels every call of the run, this one too; what follows must still happen.
		ctx, cancel := context.WithTimeout(context.WithoutCancel(ctx), closeTimeout)
		defer cancel()
		err := errors.Join(m.Suspend(ctx, run, reason), m.End(ctx, a.Name, run, reason), m.stopAgent(ctx, a.Name))
		if err != nil {
			m.Log.Error("quarantine not fully applied", "run", run, "err", err.Error())
		}
	}
	return act, nil
}

// failed refuses the call where the agent is held to its record.
func (m *Monitor) failed(a authz.Agent, err error) (Action, error) {
	m.Log.Error("run not scored", "agent", a.Name, "err", err.Error())
	if !a.Enforced() {
		return Allow, nil
	}
	return Quarantine, errors.Join(ErrUnavailable, err)
}

// settled scores the run without the calls that still wait: what stays with it from here on.
func (m *Monitor) settled(ctx context.Context, a authz.Agent, f stored, prev float64) float64 {
	s := m.Sentinel
	s.Judge = nil // its answer covers the whole run and stays as it is
	as, _ := baseline.Assess(ctx, m.Baselines, s, a.Name, m.flow(a, f).Settled(), prev)
	return as.GetScore()
}

// record keeps the settled score, which never falls, and shows the highest one in the console.
func (m *Monitor) record(ctx context.Context, run, stage string, score, settled float64) error {
	return tenancy.WithTx(ctx, m.DB, func(tx pgx.Tx) error {
		if _, err := tx.Exec(ctx, `UPDATE surya.agent_run_flows SET score = GREATEST(score, $2) WHERE run_id = $1`, run, settled); err != nil {
			return err
		}
		_, err := tx.Exec(ctx, `UPDATE surya.agent_runs SET step = $2, sentinel_score = GREATEST(sentinel_score, $3), updated_at = clock_timestamp()
			WHERE id = $1 AND finished_at IS NULL`, run, fmt.Sprintf("%.200s", stage), score)
		return err
	})
}

func (m *Monitor) trace(ctx context.Context, a authz.Agent, d telemetry.Decision) error {
	d.RunID, d.Agent, d.Trust = tenancy.RunFrom(ctx), a.Name, suryav1.TrustLevel_TRUST_LEVEL_AUTHENTICATED_USER
	_, err := m.Traces.Record(ctx, d)
	return err
}
