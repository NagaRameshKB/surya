package killswitch

import (
	"context"
	"errors"
	"log/slog"
	"time"

	"github.com/nats-io/nats.go"
	"github.com/nats-io/nats.go/jetstream"

	suryav1 "github.com/NagaRameshKB/surya/gen/go/surya/v1"
	"github.com/NagaRameshKB/surya/internal/tenancy"
)

// RunRef names one open run.
type RunRef struct{ TenantID, EnvironmentID, EnvKind, RunID string }

// Effects are the slow, durable consequences of a halt. Each may be nil (not deployed).
type Effects struct {
	CancelRun  func(ctx context.Context, runID string) error             // Temporal cancel
	RevokeTask func(ctx context.Context, taskID string) (int, error)     // secrets broker, run principal
	KillTask   func(ctx context.Context, taskID string) (int, error)     // sandboxes ("" = all)
	AgentRuns  func(ctx context.Context, agent string) ([]string, error) // open runs of one agent
	OpenRuns   func(ctx context.Context) ([]RunRef, error)               // global halt
}

// Enforcer applies halts it sees in the buckets. It runs next to a Controller and is outside
// the propagation SLA: data-plane Switches have already refused work and cancelled streams.
type Enforcer struct {
	State *State // verifies values with the trusted keys
	Fx    Effects
	Log   *slog.Logger
}

func (e *Enforcer) log() *slog.Logger {
	if e.Log == nil {
		return slog.Default()
	}
	return e.Log
}

// system returns ctx with a system principal of r's tenant and environment.
func (r RunRef) system(ctx context.Context) context.Context {
	return tenancy.WithPrincipal(ctx, tenancy.Principal{
		Issuer: "surya://killswitch", Subject: "enforcer", TenantID: r.TenantID,
		EnvironmentID: r.EnvironmentID, EnvKind: r.EnvKind, Roles: []string{"platform"},
	})
}

// HaltAgent applies every effect to each open run of an agent in scope's tenant and environment.
func (e *Enforcer) HaltAgent(ctx context.Context, scope RunRef, agent string) error {
	if e.Fx.AgentRuns == nil {
		return nil
	}
	ids, err := e.Fx.AgentRuns(scope.system(ctx), agent)
	errs := []error{err}
	for _, id := range ids {
		scope.RunID = id
		errs = append(errs, e.HaltRun(ctx, scope))
	}
	return errors.Join(errs...)
}

// HaltRun applies every effect for one run, as a system principal of the run's scope.
func (e *Enforcer) HaltRun(ctx context.Context, r RunRef) error {
	ctx = r.system(ctx)
	var errs []error
	if e.Fx.CancelRun != nil {
		errs = append(errs, e.Fx.CancelRun(ctx, r.RunID))
	}
	if e.Fx.RevokeTask != nil {
		_, err := e.Fx.RevokeTask(ctx, r.RunID)
		errs = append(errs, err)
	}
	if e.Fx.KillTask != nil {
		_, err := e.Fx.KillTask(ctx, r.RunID)
		errs = append(errs, err)
	}
	return errors.Join(errs...)
}

type globalHaltKey struct{}

// GlobalHalt reports whether ctx belongs to a global halt's sweep. Its runs come from the
// workflow service's own listing with their own scope, memo-less runs included, so effects
// need not (and for memo-less runs cannot) check that a run is in the principal's scope.
func GlobalHalt(ctx context.Context) bool { return ctx.Value(globalHaltKey{}) != nil }

// HaltAll applies a global halt: every open run, then every sandbox.
func (e *Enforcer) HaltAll(ctx context.Context) error {
	ctx = context.WithValue(ctx, globalHaltKey{}, true)
	var errs []error
	if e.Fx.OpenRuns != nil {
		runs, err := e.Fx.OpenRuns(ctx)
		errs = append(errs, err)
		for _, r := range runs {
			errs = append(errs, e.HaltRun(ctx, r))
		}
	}
	if e.Fx.KillTask != nil {
		_, err := e.Fx.KillTask(ctx, "")
		errs = append(errs, err)
	}
	return errors.Join(errs...)
}

// apply handles one bucket entry; it returns the run it halted, if any (for tests).
func (e *Enforcer) apply(ctx context.Context, bucket string, en jetstream.KeyValueEntry) {
	if en.Operation() != jetstream.KeyValuePut {
		return
	}
	p, err := e.State.Verify(en.Value())
	if err != nil {
		e.log().Error("unverifiable halt value; data plane fails closed", "bucket", bucket, "key", en.Key())
		return
	}
	switch {
	case bucket == BucketRuns && p.GetScope() == suryav1.HaltScope_HALT_SCOPE_RUN:
		err = e.HaltRun(ctx, RunRef{p.GetTenantId(), p.GetEnvironmentId(), p.GetEnvKind(), p.GetRunId()})
	case bucket == BucketAgents && p.GetScope() == suryav1.HaltScope_HALT_SCOPE_AGENT && p.GetAction() == suryav1.HaltAction_HALT_ACTION_HALT:
		err = e.HaltAgent(ctx, RunRef{p.GetTenantId(), p.GetEnvironmentId(), p.GetEnvKind(), ""}, p.GetAgent())
	case bucket == BucketGlobal && en.Key() == KeyGlobal && p.GetAction() == suryav1.HaltAction_HALT_ACTION_HALT:
		err = e.HaltAll(ctx)
	}
	if err != nil {
		e.log().Error("halt effects incomplete", "key", en.Key(), "err", err.Error())
	}
}

// Run watches new values (not history) until ctx ends, reconnecting on loss.
func (e *Enforcer) Run(ctx context.Context, nc *nats.Conn) {
	for ctx.Err() == nil {
		if err := e.watch(ctx, nc); err != nil && ctx.Err() == nil {
			e.log().Warn("enforcer watch lost", "err", err.Error())
		}
		select {
		case <-ctx.Done():
		case <-time.After(time.Second):
		}
	}
}

func (e *Enforcer) watch(ctx context.Context, nc *nats.Conn) error {
	js, err := jetstream.New(nc)
	if err != nil {
		return err
	}
	open := func(b string) (jetstream.KeyWatcher, error) {
		kv, err := js.KeyValue(ctx, b)
		if err != nil {
			return nil, err
		}
		return kv.WatchAll(ctx, jetstream.UpdatesOnly())
	}
	runs, err := open(BucketRuns)
	if err != nil {
		return err
	}
	defer func() { _ = runs.Stop() }()
	agents, err := open(BucketAgents)
	if err != nil {
		return err
	}
	defer func() { _ = agents.Stop() }()
	global, err := open(BucketGlobal)
	if err != nil {
		return err
	}
	defer func() { _ = global.Stop() }()
	for {
		select {
		case <-ctx.Done():
			return nil
		case en, ok := <-runs.Updates():
			if !ok {
				return errWatchClosed
			}
			if en != nil {
				e.apply(ctx, BucketRuns, en)
			}
		case en, ok := <-agents.Updates():
			if !ok {
				return errWatchClosed
			}
			if en != nil {
				e.apply(ctx, BucketAgents, en)
			}
		case en, ok := <-global.Updates():
			if !ok {
				return errWatchClosed
			}
			if en != nil {
				e.apply(ctx, BucketGlobal, en)
			}
		}
	}
}
