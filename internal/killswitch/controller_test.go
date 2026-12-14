package killswitch

import (
	"context"
	"errors"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/nats-io/nats-server/v2/server"
	"github.com/nats-io/nats.go"
	"github.com/nats-io/nats.go/jetstream"

	suryav1 "github.com/NagaRameshKB/surya/gen/go/surya/v1"
	"github.com/NagaRameshKB/surya/internal/audit"
	"github.com/NagaRameshKB/surya/internal/authz"
	"github.com/NagaRameshKB/surya/internal/registry/signing"
	"github.com/NagaRameshKB/surya/internal/tenancy"
	"github.com/NagaRameshKB/surya/internal/testnats"
)

type fakeAudit struct {
	mu     sync.Mutex
	fail   atomic.Bool
	events []audit.Event
}

func (f *fakeAudit) Record(_ context.Context, ev audit.Event) error {
	if f.fail.Load() {
		return errors.New("ledger down")
	}
	f.mu.Lock()
	f.events = append(f.events, ev)
	f.mu.Unlock()
	return nil
}

func (f *fakeAudit) types() []string {
	f.mu.Lock()
	defer f.mu.Unlock()
	var out []string
	for _, e := range f.events {
		out = append(out, e.Type)
	}
	return out
}

type rig struct {
	nc   *nats.Conn
	ctl  *Controller
	sw   *Switch
	au   *fakeAudit
	keys signing.Keyring
	srv  *server.Server
}

func newRig(t *testing.T, bootstrap bool) *rig {
	t.Helper()
	srv := testnats.Server(t)
	pub, priv := testnats.Key(t)
	az, err := authz.New(context.Background())
	if err != nil {
		t.Fatal(err)
	}
	au := &fakeAudit{}
	nc := testnats.Conn(t, srv)
	ctl, err := NewController(context.Background(), nc, Config{
		ID: "ctl-1", KeyID: "halt-1", Key: signing.Ed25519Private(priv), Authz: az, Audit: au, Bootstrap: bootstrap,
	})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(ctl.Close)
	hctx, cancel := context.WithCancel(context.Background())
	t.Cleanup(cancel)
	go ctl.Heartbeat(hctx, 50*time.Millisecond)
	keys := signing.Keyring{"halt-1": signing.Ed25519Public(pub)}
	sw, err := Start(testnats.Conn(t, srv), NewState(keys, time.Second, nil), nil)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(sw.Close)
	return &rig{nc: nc, ctl: ctl, sw: sw, au: au, keys: keys, srv: srv}
}

func waitFor(t *testing.T, what string, d time.Duration, ok func() bool) {
	t.Helper()
	deadline := time.Now().Add(d)
	for !ok() {
		if time.Now().After(deadline) {
			t.Fatalf("timed out after %v waiting for %s", d, what)
		}
		time.Sleep(2 * time.Millisecond)
	}
}

func op(subject, kind, acr string, roles ...string) context.Context {
	return tenancy.WithPrincipal(context.Background(), tenancy.Principal{
		Issuer: "https://idp", Subject: subject, TenantID: tenantA, EnvironmentID: envA,
		EnvKind: kind, Roles: roles, ACR: acr,
	})
}

func running(r *rig) func() bool { return func() bool { return r.sw.Check("") == nil } }

func TestFreshInstallStaysHaltedWithoutBootstrap(t *testing.T) {
	r := newRig(t, false)
	time.Sleep(300 * time.Millisecond)
	if err := r.sw.Check(""); !errors.Is(err, ErrNotConfirmed) {
		t.Fatalf("fresh install without bootstrap must stay halted: %v", err)
	}
}

func TestRunHaltPropagates(t *testing.T) {
	r := newRig(t, true)
	waitFor(t, "running", 3*time.Second, running(r))
	ctx, stop := r.sw.BindRun(runCtx(runA))
	defer stop()
	other, stop2 := r.sw.BindRun(runCtx(runB))
	defer stop2()
	if _, err := r.ctl.HaltRun(op("dev", "dev", "pwd", "developer"), runA, "x"); !errors.Is(err, ErrForbidden) {
		t.Fatalf("developer halted a run: %v", err)
	}
	start := time.Now()
	rc, err := r.ctl.HaltRun(op("alice", "prod", "pwd", "operator"), runA, "runaway")
	if err != nil || rc.AuditPending {
		t.Fatalf("halt: %v %+v", err, rc)
	}
	select {
	case <-ctx.Done():
		t.Logf("run halt propagated in %v", time.Since(start))
	case <-time.After(100 * time.Millisecond):
		t.Fatal("run halt not propagated within 100 ms")
	}
	if other.Err() != nil {
		t.Fatal("halting run A cancelled run B")
	}
	if _, err := r.ctl.HaltRun(op("alice", "prod", "pwd", "operator"), runA, "again"); err != nil {
		t.Fatalf("second halt of the same run must be idempotent: %v", err)
	}
	if _, err := r.ctl.HaltRun(op("alice", "prod", "pwd", "operator"), "not-a-uuid", "x"); !errors.Is(err, ErrBadRequest) {
		t.Fatalf("bad run id: %v", err)
	}
	if _, err := r.ctl.HaltRun(context.Background(), runA, "x"); !errors.Is(err, ErrForbidden) {
		t.Fatalf("no principal: %v", err)
	}
	if got := r.au.types(); len(got) < 1 || got[0] != "killswitch.halt" {
		t.Fatalf("audit = %v", got)
	}
}

func TestGlobalHaltAndDualControlLift(t *testing.T) {
	r := newRig(t, true)
	waitFor(t, "running", 3*time.Second, running(r))
	ctx, stop := r.sw.BindRun(runCtx(runA))
	defer stop()
	if _, err := r.ctl.HaltGlobal(op("ops1", "prod", "pwd", "platform_operator"), "x"); !errors.Is(err, ErrForbidden) {
		t.Fatalf("global halt without MFA: %v", err)
	}
	if _, err := r.ctl.HaltGlobal(op("admin", "prod", "mfa", "tenant_admin"), "x"); !errors.Is(err, ErrForbidden) {
		t.Fatalf("tenant admin halted the platform: %v", err)
	}
	start := time.Now()
	if _, err := r.ctl.HaltGlobal(op("ops1", "prod", "mfa", "platform_operator"), "incident 42"); err != nil {
		t.Fatal(err)
	}
	select {
	case <-ctx.Done():
		t.Logf("global halt propagated in %v", time.Since(start))
	case <-time.After(100 * time.Millisecond):
		t.Fatal("global halt not propagated within 100 ms")
	}
	ops1 := op("ops1", "prod", "mfa", "platform_operator")
	lr, err := r.ctl.RequestLift(ops1, "resolved")
	if err != nil {
		t.Fatal(err)
	}
	if err := r.ctl.ConfirmLift(ops1, lr.ID); !errors.Is(err, ErrForbidden) {
		t.Fatalf("requester confirmed own lift: %v", err)
	}
	if err := r.ctl.ConfirmLift(op("ops2", "prod", "pwd", "platform_operator"), lr.ID); !errors.Is(err, ErrForbidden) {
		t.Fatalf("lift confirmed without MFA: %v", err)
	}
	time.Sleep(150 * time.Millisecond)
	if r.sw.Check("") == nil {
		t.Fatal("platform resumed before a second operator confirmed")
	}
	ops2 := op("ops2", "prod", "mfa", "platform_operator")
	if err := r.ctl.ConfirmLift(ops2, lr.ID); err != nil {
		t.Fatal(err)
	}
	waitFor(t, "resume", time.Second, running(r))
	if err := r.ctl.ConfirmLift(ops2, lr.ID); !errors.Is(err, ErrNotFound) {
		t.Fatalf("lift request reused: %v", err)
	}
	if err := r.ctl.ConfirmLift(ops2, "nope"); !errors.Is(err, ErrNotFound) {
		t.Fatalf("bad id: %v", err)
	}
	want := []string{"killswitch.halt", "killswitch.lift.request", "killswitch.lift.confirm"}
	if got := r.au.types(); len(got) != 3 || got[0] != want[0] || got[1] != want[1] || got[2] != want[2] {
		t.Fatalf("audit = %v", got)
	}
}

func TestForgedLiftRequestIsNotConfirmable(t *testing.T) {
	r := newRig(t, true)
	js, _ := jetstream.New(r.nc)
	kv, err := js.KeyValue(context.Background(), BucketLifts)
	if err != nil {
		t.Fatal(err)
	}
	_, other := testnats.Key(t)
	id := newID()
	forged := signer{"halt-1", other}.value(t, SignKind, &suryav1.HaltPayload{
		Scope: suryav1.HaltScope_HALT_SCOPE_GLOBAL, Action: resumed, IssuedBy: "https://idp#ghost",
		RunId: id, ConfirmedBy: []string{"https://idp#ghost"},
	})
	if _, err := kv.Create(context.Background(), id, forged); err != nil {
		t.Fatal(err)
	}
	if err := r.ctl.ConfirmLift(op("ops2", "prod", "mfa", "platform_operator"), id); !errors.Is(err, ErrNotFound) {
		t.Fatalf("forged request confirmed: %v", err)
	}
}

func TestHaltIsNotBlockedByAuditOutage(t *testing.T) {
	r := newRig(t, true)
	waitFor(t, "running", 3*time.Second, running(r))
	ctx, stop := r.sw.BindRun(runCtx(runA))
	defer stop()
	r.au.fail.Store(true)
	rc, err := r.ctl.HaltRun(op("alice", "dev", "pwd", "operator"), runA, "ledger down")
	if err != nil || !rc.AuditPending {
		t.Fatalf("halt during audit outage: %v %+v", err, rc)
	}
	waitFor(t, "halt despite audit outage", 100*time.Millisecond, func() bool { return ctx.Err() != nil })
	if _, err := r.ctl.RequestLift(op("ops1", "prod", "mfa", "platform_operator"), "x"); !errors.Is(err, ErrUnavailable) {
		t.Fatalf("lift request must fail without audit (invariant 7): %v", err)
	}
	r.au.fail.Store(false)
	waitFor(t, "spooled audit flushed", 3*time.Second, func() bool { return r.ctl.spool.pending() == 0 && len(r.au.types()) == 1 })
}

func TestHeartbeatLossHaltsDataPlane(t *testing.T) {
	r := newRig(t, true)
	waitFor(t, "running", 3*time.Second, running(r))
	ctx, stop := r.sw.BindRun(runCtx(runA))
	defer stop()
	r.ctl.nc.Close() // controller gone: no heartbeats
	waitFor(t, "fail closed on heartbeat loss", 1500*time.Millisecond, func() bool {
		return errors.Is(context.Cause(ctx), ErrNoHeartbeat)
	})
}

func TestBootstrapNeverOverridesHistory(t *testing.T) {
	r := newRig(t, true)
	if _, err := r.ctl.HaltGlobal(op("ops1", "prod", "mfa", "platform_operator"), "x"); err != nil {
		t.Fatal(err)
	}
	js, _ := jetstream.New(r.nc)
	kv, _ := js.KeyValue(context.Background(), BucketGlobal)
	if err := kv.Delete(context.Background(), KeyGlobal); err != nil { // attacker deletes the key
		t.Fatal(err)
	}
	if err := r.ctl.bootstrap(context.Background()); err != nil {
		t.Fatal(err)
	}
	if _, err := kv.Get(context.Background(), KeyGlobal); !errors.Is(err, jetstream.ErrKeyNotFound) {
		t.Fatalf("bootstrap wrote RESUMED over an existing history: %v", err)
	}
	time.Sleep(150 * time.Millisecond)
	if r.sw.Check("") == nil {
		t.Fatal("deleting the global key resumed the platform")
	}
}
