package tenancy

import "context"

type runKey struct{}

// WithRun marks ctx as work for one agent run (M4). The run id scopes kill-switch halts and
// governor windows; tenant and environment still come only from the verified principal.
func WithRun(ctx context.Context, runID string) context.Context {
	return context.WithValue(ctx, runKey{}, runID)
}

// RunFrom returns the run id set by WithRun, or "".
func RunFrom(ctx context.Context) string {
	s, _ := ctx.Value(runKey{}).(string)
	return s
}
