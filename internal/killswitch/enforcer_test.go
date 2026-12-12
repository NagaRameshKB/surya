package killswitch

import (
	"context"
	"errors"
	"slices"
	"sync"
	"testing"
	"time"

	"github.com/nats-io/nats.go/jetstream"

	"github.com/NagaRameshKB/surya/internal/tenancy"
)

type calls struct {
	mu  sync.Mutex
	log []string
}

func (c *calls) add(s string) { c.mu.Lock(); c.log = append(c.log, s); c.mu.Unlock() }
func (c *calls) has(s string) bool {
	c.mu.Lock()
	defer c.mu.Unlock()
	return slices.Contains(c.log, s)
}

func TestEnforcerAppliesEffects(t *testing.T) {
	r := newRig(t, true)
	cl := &calls{}
	scoped := func(ctx context.Context) string {
		p, err := tenancy.From(ctx)
		if err != nil {
			return "no-principal"
		}
		return p.TenantID + "/" + p.EnvironmentID
	}
	e := &Enforcer{State: r.sw.State, Fx: Effects{
		CancelRun: func(ctx context.Context, id string) error { cl.add("cancel " + id + " " + scoped(ctx)); return nil },
		RevokeTask: func(ctx context.Context, id string) (int, error) {
			cl.add("revoke " + id + " " + scoped(ctx))
			return 1, nil
		},
		KillTask: func(_ context.Context, id string) (int, error) { cl.add("kill " + id); return 1, nil },
		OpenRuns: func(context.Context) ([]RunRef, error) {
			return []RunRef{{tenantA, envA, "dev", runB}}, errors.New("partial listing")
		},
	}}
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	go e.Run(ctx, r.nc)
	time.Sleep(200 * time.Millisecond) // watcher up
	if _, err := r.ctl.HaltRun(op("alice", "dev", "pwd", "operator"), runA, "x"); err != nil {
		t.Fatal(err)
	}
	scope := tenantA + "/" + envA
	waitFor(t, "run effects", 2*time.Second, func() bool {
		return cl.has("cancel "+runA+" "+scope) && cl.has("revoke "+runA+" "+scope) && cl.has("kill "+runA)
	})
	if _, err := r.ctl.HaltGlobal(op("ops", "prod", "mfa", "platform_operator"), "x"); err != nil {
		t.Fatal(err)
	}
	waitFor(t, "global effects", 2*time.Second, func() bool {
		return cl.has("cancel "+runB+" "+scope) && cl.has("kill ")
	})
}

func TestEnforcerIgnoresUnverifiableValues(t *testing.T) {
	r := newRig(t, true)
	cl := &calls{}
	e := &Enforcer{State: r.sw.State, Fx: Effects{
		CancelRun: func(_ context.Context, id string) error { cl.add(id); return nil },
	}}
	js, _ := jetstream.New(r.nc)
	kv, _ := js.KeyValue(context.Background(), BucketRuns)
	en, err := kv.Put(context.Background(), RunKey(tenantA, envA, runA), []byte("forged"))
	if err != nil {
		t.Fatal(err)
	}
	got, _ := kv.GetRevision(context.Background(), RunKey(tenantA, envA, runA), en)
	e.apply(context.Background(), BucketRuns, got)
	if len(cl.log) != 0 {
		t.Fatalf("effects ran for an unverifiable value: %v", cl.log)
	}
	if err := (&Enforcer{}).HaltAll(context.Background()); err != nil {
		t.Fatalf("no effects configured: %v", err)
	}
}
