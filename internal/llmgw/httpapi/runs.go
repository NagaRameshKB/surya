package httpapi

import (
	"context"
	"errors"

	"github.com/NagaRameshKB/surya/internal/llmgw"
	"github.com/NagaRameshKB/surya/internal/runs"
	"github.com/NagaRameshKB/surya/internal/tenancy"
)

// RunHeader names the client run a model call belongs to (OSS-03 G1). With it, a run halt
// stops the call and the run's budget counts it.
const RunHeader = "X-Surya-Run-Id"

// clientRun admits id only when it is a working client run of the caller, and returns ctx
// scoped to it. Unknown, foreign and finished runs are refused alike (403).
func (h *chat) clientRun(ctx context.Context, id string) (context.Context, error) {
	if h.runs == nil {
		return ctx, llmgw.ErrForbidden
	}
	switch err := h.runs.Check(ctx, id); {
	case err == nil:
		return tenancy.WithRun(ctx, id), nil
	case errors.Is(err, runs.ErrNotFound), errors.Is(err, runs.ErrForbidden):
		return ctx, errors.Join(llmgw.ErrForbidden, err)
	default:
		return ctx, errors.Join(llmgw.ErrUnavailable, err)
	}
}
