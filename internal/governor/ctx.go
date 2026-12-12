package governor

import (
	"context"
	"errors"
	"fmt"

	suryav1 "github.com/NagaRameshKB/surya/gen/go/surya/v1"
	"github.com/NagaRameshKB/surya/internal/tenancy"
)

// ErrDenied is returned by Check when the governor throttles or suspends.
var ErrDenied = errors.New("governor: denied")

// Denial carries the verdict behind ErrDenied.
type Denial struct{ V Verdict }

func (d *Denial) Error() string {
	return fmt.Sprintf("%v: %s (%s)", ErrDenied, d.V.Detector, d.V.Detail)
}

// Unwrap lets errors.Is(err, ErrDenied) match.
func (d *Denial) Unwrap() error { return ErrDenied }

// Event fills scope fields from the verified principal and run in ctx.
func Event(ctx context.Context, kind suryav1.TelemetryKind) (*suryav1.TelemetryEvent, error) {
	p, err := tenancy.From(ctx)
	if err != nil {
		return nil, err
	}
	return &suryav1.TelemetryEvent{
		Kind: kind, TenantId: p.TenantID, EnvironmentId: p.EnvironmentID, EnvKind: p.EnvKind, RunId: tenancy.RunFrom(ctx),
	}, nil
}

// Check admits one event for ctx's principal and run; a refusal returns a *Denial.
func (b *Bus) Check(ctx context.Context, kind suryav1.TelemetryKind, agent, tool, argsSHA string, chain []string) error {
	ev, err := Event(ctx, kind)
	if err != nil {
		return errors.Join(ErrDenied, err)
	}
	ev.Agent, ev.Tool, ev.ArgsSha256, ev.Chain = agent, tool, argsSHA, chain
	if v := b.Admit(ev); !v.Allowed() {
		return &Denial{V: v}
	}
	return nil
}

// Spent reports a completed LLM call's cost for ctx's tenant and environment.
func (b *Bus) Spent(ctx context.Context, costMicroUSD int64) {
	if ev, err := Event(ctx, suryav1.TelemetryKind_TELEMETRY_KIND_LLM_CALL); err == nil {
		ev.CostMicroUsd = costMicroUSD
		b.Report(ev)
	}
}
