package orchestrator

import (
	"context"
	"fmt"

	suryav1 "github.com/NagaRameshKB/surya/gen/go/surya/v1"
	"github.com/NagaRameshKB/surya/internal/sentinel"
	"github.com/NagaRameshKB/surya/internal/telemetry"
)

// Baselines is satisfied by baseline.Store (docs/design/behaviour-baselines.md).
type Baselines interface {
	Load(ctx context.Context, agent string) (*sentinel.Profile, error)
	Learn(ctx context.Context, agent, runID string, f sentinel.Flow) (bool, error)
}

// assess scores the flow, with the agent's behaviour baseline when one is configured. It
// returns the decision-trace checks that say how the baseline took part (nil when off).
func (a *Activities) assess(ctx context.Context, s sentinel.Sentinel, in GuardInput) (*suryav1.SentinelAssessment, []telemetry.Check) {
	if a.Baselines == nil {
		return s.Assess(ctx, in.Flow, in.Prev), nil
	}
	p, err := a.Baselines.Load(ctx, in.Scope.Agent)
	if err != nil {
		// Fail safe: the fixed detectors decide alone, exactly as without baselines.
		return s.AssessUnavailable(ctx, in.Flow, in.Prev, err.Error()),
			[]telemetry.Check{{Name: "behaviour_baseline", Passed: false, Detail: "unavailable; fixed detectors only"}}
	}
	as := s.AssessWith(ctx, in.Flow, in.Prev, p)
	minRuns, _ := s.Support()
	c := telemetry.Check{Name: "behaviour_baseline", Passed: true}
	switch {
	case p == nil || p.Runs < minRuns:
		n := 0
		if p != nil {
			n = p.Runs
		}
		c.Detail = fmt.Sprintf("cold (%d/%d clean runs); fixed detectors only", n, minRuns)
	default:
		c.Detail = fmt.Sprintf("warm (%d clean runs); no drift", p.Runs)
		for _, g := range as.GetSignals() {
			if g.GetDetector() == sentinel.DetBaselineDrift {
				c.Passed = false
				c.Detail = fmt.Sprintf("drift %.2f: %s", g.GetScore(), g.GetEvidence())
			}
		}
	}
	return as, []telemetry.Check{c}
}

// learn adds a clean, finished run to the agent's baseline. A failure never fails the run:
// a lost observation only keeps the baseline colder, which is the safe direction.
func (a *Activities) learn(ctx context.Context, in GuardInput) telemetry.Check {
	ok, err := a.Baselines.Learn(ctx, in.Scope.Agent, in.Scope.RunID, in.Flow)
	switch {
	case err != nil:
		return telemetry.Check{Name: "baseline_learn", Passed: false, Detail: "not learned: " + clip(err.Error(), 120)}
	case !ok:
		return telemetry.Check{Name: "baseline_learn", Passed: true, Detail: "already learned"}
	}
	return telemetry.Check{Name: "baseline_learn", Passed: true, Detail: "clean run learned"}
}
