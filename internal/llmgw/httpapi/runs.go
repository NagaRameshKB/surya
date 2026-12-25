package httpapi

import (
	"context"
	"errors"

	"github.com/NagaRameshKB/surya/internal/killswitch"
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
	case errors.Is(err, runs.ErrHalted): // the caller's own run, ended by an earlier halt: scope run
		return ctx, errors.Join(llmgw.ErrHalted, err)
	case errors.Is(err, runs.ErrNotFound), errors.Is(err, runs.ErrForbidden):
		return ctx, errors.Join(llmgw.ErrForbidden, err)
	default:
		return ctx, errors.Join(llmgw.ErrUnavailable, err)
	}
}

// answered lets the run registry see a model's answer: it notes it for an evaluation run, and tells
// the sentinel of an external agent's run what it looks like. An answer that cannot be noted is
// not given, or they would miss it.
func (h *chat) answered(ctx context.Context, text string) error {
	if h.runs == nil || tenancy.RunFrom(ctx) == "" {
		return nil
	}
	if err := h.runs.Answered(ctx, text); err != nil {
		return errors.Join(llmgw.ErrUnavailable, err)
	}
	return nil
}

// endHalted ends the client run in ctx as halted when the kill switch refused or stopped its model
// call with err (D1: a halt is final). The refusal stands whether or not this is recorded.
func (h *chat) endHalted(ctx context.Context, err error) {
	id := tenancy.RunFrom(ctx)
	if h.runs == nil || id == "" || !errors.Is(err, llmgw.ErrHalted) {
		return
	}
	ctx, cancel := context.WithTimeout(context.WithoutCancel(ctx), runs.HaltTimeout)
	defer cancel()
	if e := h.runs.Halted(ctx, id, killswitch.Scope(err)); e != nil && !errors.Is(e, runs.ErrNotFound) {
		h.log.Error("halted client run not recorded", "run", id, "err", e.Error())
	}
}
