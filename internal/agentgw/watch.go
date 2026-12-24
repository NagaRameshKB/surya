package agentgw

import (
	"context"
	"fmt"

	"github.com/NagaRameshKB/surya/internal/audit"
	"github.com/NagaRameshKB/surya/internal/orchestrator"
	"github.com/NagaRameshKB/surya/internal/sentinel"
	"github.com/NagaRameshKB/surya/internal/sentinel/baseline"
	"github.com/NagaRameshKB/surya/internal/sentinel/supervise"
	"github.com/NagaRameshKB/surya/internal/tenancy"
)

// sentinelOf returns the configured sentinel, without its judge, and the baselines (nil: off).
func sentinelOf(cfg Config, db tenancy.Beginner) (s sentinel.Sentinel, b baseline.Baselines) {
	c := cfg.Sentinel
	if c == nil {
		return s, nil
	}
	s.FlagAt, s.QuarantineAt = c.FlagAt, c.QuarantineAt
	if bl := c.Baseline; bl != nil && bl.Enabled {
		s.MinRuns, s.MinSupport = bl.MinRuns, bl.MinSupport
		b = baseline.Store{DB: db}
	}
	return s, b
}

// buildWatch puts the runs of external agents under the same sentinel as SURYA's own.
func buildWatch(cfg Config, d Deps, rec audit.Recorder, b *Built, key []byte) (*supervise.Monitor, error) {
	sealer, err := supervise.NewSealer(key)
	if err != nil {
		return nil, fmt.Errorf("agentgw: %w", err)
	}
	s, base := sentinelOf(cfg, d.DB)
	if cfg.Sentinel != nil && cfg.Sentinel.Judge && d.LLM != nil {
		s.Judge = externalJudge{orchestrator.LLMJudge{LLM: d.LLM}}
	}
	return &supervise.Monitor{
		DB: d.DB, Sealer: sealer, Sentinel: s, Baselines: base, Audit: rec, Traces: b.Traces, Log: d.Log, End: b.Runs.End,
		Suspend: func(ctx context.Context, runID, reason string) error {
			_, err := b.Halts.SuspendRun(ctx, runID, "sentinel", reason)
			return err
		},
		Stop: func(ctx context.Context, agent, reason string) error {
			_, err := b.Halts.StopAgent(ctx, agent, "sentinel", reason)
			return err
		},
	}, nil
}

// externalJudge asks the model judge as the platform, not as the external agent that called.
type externalJudge struct{ orchestrator.LLMJudge }

func (j externalJudge) Judge(ctx context.Context, f sentinel.Flow) (float64, string, error) {
	p, err := tenancy.From(ctx)
	if err != nil {
		return 0, "", err
	}
	return j.LLMJudge.Judge(tenancy.WithPrincipal(ctx, tenancy.Principal{
		Issuer: "surya://orchestrator", Subject: "agent:" + orchestrator.JudgeAgent, TenantID: p.TenantID,
		EnvironmentID: p.EnvironmentID, EnvKind: p.EnvKind, Roles: []string{"agent_runtime"},
	}), f)
}
