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

// evaluate notes a call of an evaluation run before it is made. A gated one is not made at all:
// the agent is told so and may go on. done is false when the call takes the ordinary path.
func (g *Gateway) evaluate(ctx context.Context, a authz.Agent, tool string, gated bool) (done bool, res any, e *rpcError) {
	if g.Runs == nil || !a.Enforced() || !a.External {
		return false, nil, nil
	}
	yes, err := g.Runs.Evaluating(ctx)
	kind := runs.SawCall
	if gated {
		kind = runs.SawProposal
	}
	if err == nil && yes {
		err = g.Runs.Note(ctx, kind, tool)
	}
	switch {
	case err != nil:
		g.log().Error("evaluation run", "tool", tool, "err", err.Error())
		return true, nil, rpcErr(codeUnavailable, "run registry unavailable", nil)
	case !yes || !gated:
		return false, nil, nil
	}
	if e := g.runLimit(ctx, a, true); e != nil {
		return true, nil, e
	}
	return true, map[string]any{
		"resultType": "complete", "isError": false,
		"content": []any{map[string]string{"type": "text", "text": "Evaluation: this call was recorded and not carried out."}},
		"_meta":   map[string]any{metaTrust: "tool_output", "dev.surya/dryRun": true},
	}, nil
}
