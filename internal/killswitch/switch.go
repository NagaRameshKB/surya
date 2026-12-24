package killswitch

import (
	"context"
	"log/slog"
	"sync"
	"time"

	"github.com/nats-io/nats.go"
	"github.com/nats-io/nats.go/jetstream"

	"github.com/NagaRameshKB/surya/internal/tenancy"
)

// Switch keeps a State in step with the NATS halt buckets and heartbeat. It is the only
// kill-switch component in data-plane processes; it never writes.
type Switch struct {
	*State
	nc     *nats.Conn
	log    *slog.Logger
	cancel context.CancelFunc
	done   sync.WaitGroup
}

// Start watches the halt buckets and heartbeats until Close. The State stays halted until a
// verified RESUMED value, both watches and a heartbeat have been seen.
func Start(nc *nats.Conn, st *State, log *slog.Logger) (*Switch, error) {
	if log == nil {
		log = slog.Default()
	}
	sub, err := nc.Subscribe(SubjectBeat, func(m *nats.Msg) { st.Beat(m.Data) })
	if err != nil {
		return nil, err
	}
	ctx, cancel := context.WithCancel(context.Background())
	sw := &Switch{State: st, nc: nc, log: log, cancel: cancel}
	sw.done.Add(2)
	go func() {
		defer sw.done.Done()
		defer func() { _ = sub.Unsubscribe() }()
		t := time.NewTicker(100 * time.Millisecond)
		defer t.Stop()
		for {
			select {
			case <-ctx.Done():
				return
			case <-t.C:
				st.Tick()
			}
		}
	}()
	go func() { defer sw.done.Done(); sw.watchLoop(ctx) }()
	return sw, nil
}

// Close stops watching; the State is left halted.
func (sw *Switch) Close() {
	sw.cancel()
	sw.done.Wait()
	sw.SetWatching(false)
}

func (sw *Switch) watchLoop(ctx context.Context) {
	for ctx.Err() == nil {
		if err := sw.watchOnce(ctx); err != nil && ctx.Err() == nil {
			sw.log.Warn("kill-switch watch lost; failing closed", "err", err.Error())
		}
		sw.SetWatching(false)
		select {
		case <-ctx.Done():
		case <-time.After(200 * time.Millisecond):
		}
	}
}

func (sw *Switch) watchOnce(ctx context.Context) error {
	js, err := jetstream.New(sw.nc)
	if err != nil {
		return err
	}
	wctx, cancel := context.WithCancel(ctx)
	defer cancel()
	watch := func(bucket string) (jetstream.KeyWatcher, error) {
		kv, err := js.KeyValue(wctx, bucket)
		if err != nil {
			return nil, err
		}
		return kv.WatchAll(wctx)
	}
	runs, err := watch(BucketRuns)
	if err != nil {
		return err
	}
	defer func() { _ = runs.Stop() }()
	agents, err := watch(BucketAgents)
	if err != nil {
		return err
	}
	defer func() { _ = agents.Stop() }()
	global, err := watch(BucketGlobal)
	if err != nil {
		return err
	}
	defer func() { _ = global.Stop() }()
	runsReady, agentsReady, globalReady := false, false, false
	for {
		select {
		case <-ctx.Done():
			return nil
		case e, ok := <-runs.Updates():
			if !ok {
				return errWatchClosed
			}
			if e == nil {
				runsReady = true
			} else {
				sw.ApplyRun(e.Key(), e.Value(), e.Operation() != jetstream.KeyValuePut)
			}
		case e, ok := <-agents.Updates():
			if !ok {
				return errWatchClosed
			}
			if e == nil {
				agentsReady = true
			} else {
				sw.ApplyAgent(e.Key(), e.Value(), e.Revision(), e.Operation() != jetstream.KeyValuePut)
			}
		case e, ok := <-global.Updates():
			if !ok {
				return errWatchClosed
			}
			if e == nil {
				globalReady = true
			} else if e.Key() == KeyGlobal {
				sw.ApplyGlobal(e.Value(), e.Revision(), e.Operation() != jetstream.KeyValuePut)
			}
		}
		if runsReady && agentsReady && globalReady {
			sw.SetWatching(true)
		}
	}
}

func runKeyFrom(ctx context.Context) string {
	run := tenancy.RunFrom(ctx)
	if run == "" {
		return ""
	}
	p, err := tenancy.From(ctx)
	if err != nil {
		return ""
	}
	return RunKey(p.TenantID, p.EnvironmentID, run)
}

func agentKeyFrom(ctx context.Context) string {
	p, err := tenancy.From(ctx)
	if err != nil {
		return ""
	}
	return AgentKey(p.TenantID, p.EnvironmentID, tenancy.AgentFrom(ctx))
}

// Halted implements llmgw.Halter: nil only when neither the platform nor ctx's run
// or agent is halted.
func (s *State) Halted(ctx context.Context) error {
	if err := s.Check(runKeyFrom(ctx)); err != nil {
		return err
	}
	return s.Check(agentKeyFrom(ctx))
}

// BindRun is Bind for ctx's own run and agent (only the global scope when ctx has neither).
func (s *State) BindRun(ctx context.Context) (context.Context, context.CancelFunc) {
	key := agentKeyFrom(ctx)
	ctx, stop := s.Bind(ctx, runKeyFrom(ctx))
	if key == "" {
		return ctx, stop
	}
	ctx, stopAgent := s.Bind(ctx, key)
	return ctx, func() { stopAgent(); stop() }
}
