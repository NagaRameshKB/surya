package mcpgw

import (
	"context"
	"errors"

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
