package mcpgw

import (
	"context"
	"errors"

	"github.com/NagaRameshKB/surya/internal/authz"
	"github.com/NagaRameshKB/surya/internal/registry/tools"
	"github.com/NagaRameshKB/surya/internal/runs"
)

// clientRun admits a client run id only when the registry of client runs confirms it is a
// working run of the caller (G1). Unknown, foreign and finished runs are refused alike.
func (g *Gateway) clientRun(ctx context.Context, id string) *rpcError {
	if g.Runs == nil {
		return rpcErr(codeForbidden, "run not permitted", nil)
	}
	switch err := g.Runs.Check(ctx, id); {
	case err == nil:
		return nil
	case errors.Is(err, runs.ErrNotFound), errors.Is(err, runs.ErrForbidden):
		return rpcErr(codeForbidden, "run not permitted", nil)
	default:
		g.log().Error("client run check failed", "err", err.Error())
		return rpcErr(codeUnavailable, "run registry unavailable", nil)
	}
}

// runLimit refuses a tool call of a run that reached a limit of its agent's record, and counts
// the call when it is about to be made. Like a halted run, the run is over and must not be retried.
func (g *Gateway) runLimit(ctx context.Context, a authz.Agent, count bool) *rpcError {
	if !a.Enforced() {
		return nil
	}
	err := runs.ErrUnavailable
	switch {
	case g.Runs == nil:
	case count:
		err = g.Runs.CountTool(ctx, a)
	default:
		err = g.Runs.Live(ctx, a, 1)
	}
	switch {
	case err == nil:
		return nil
	case errors.Is(err, runs.ErrOver):
		return rpcErr(codeHalted, "the run reached a limit of its agent's record and has ended", map[string]any{"scope": "run"})
	case errors.Is(err, runs.ErrNotFound), errors.Is(err, runs.ErrForbidden):
		return rpcErr(codeForbidden, "run not permitted", nil)
	}
	g.log().Error("run limit check failed", "err", err.Error())
	return rpcErr(codeUnavailable, "run registry unavailable", nil)
}

// asReviewed reports whether an agent held to its record may use t: a tool of another pack must
// still be the one its review saw.
func asReviewed(a authz.Agent, t tools.Tool) bool {
	r, shared := a.Reviewed[t.Name]
	return !a.Enforced() || !shared || t.Fits(r)
}
