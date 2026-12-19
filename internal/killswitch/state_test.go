package killswitch

import (
	"context"
	"crypto/ed25519"
	"errors"
	"fmt"
	"sync"
	"testing"
	"time"

	"google.golang.org/protobuf/proto"

	suryav1 "github.com/NagaRameshKB/surya/gen/go/surya/v1"
	"github.com/NagaRameshKB/surya/internal/registry/signing"
	"github.com/NagaRameshKB/surya/internal/tenancy"
	"github.com/NagaRameshKB/surya/internal/testnats"
)

const (
	tenantA = "11111111-1111-4111-8111-111111111111"
	envA    = "22222222-2222-4222-8222-222222222222"
	runA    = "33333333-3333-4333-8333-333333333333"
	runB    = "44444444-4444-4444-8444-444444444444"
)

type clock struct {
	mu sync.Mutex
	t  time.Time
}

func (c *clock) now() time.Time { c.mu.Lock(); defer c.mu.Unlock(); return c.t }
func (c *clock) add(d time.Duration) {
	c.mu.Lock()
	c.t = c.t.Add(d)
	c.mu.Unlock()
}

type signer struct {
	id   string
	priv ed25519.PrivateKey
}

func (s signer) value(t *testing.T, kind string, m proto.Message) []byte {
	t.Helper()
	pl, err := proto.Marshal(m)
	if err != nil {
		t.Fatal(err)
	}
	raw, err := proto.Marshal(&suryav1.SignedHalt{Payload: pl, KeyId: s.id, Signature: signing.Sign(s.priv, kind, pl)})
	if err != nil {
		t.Fatal(err)
	}
	return raw
}

func global(action suryav1.HaltAction, seq uint64, by string, confirmers ...string) *suryav1.HaltPayload {
	return &suryav1.HaltPayload{
		Scope: suryav1.HaltScope_HALT_SCOPE_GLOBAL, Action: action, Seq: seq, IssuedBy: by, ConfirmedBy: confirmers,
	}
}

var resumed = suryav1.HaltAction_HALT_ACTION_RESUMED

// live returns a State that is running: watch up, fresh heartbeat, bootstrap RESUMED.
func live(t *testing.T) (*State, signer, *clock) {
	t.Helper()
	pub, priv := testnats.Key(t)
	sg := signer{"halt-1", priv}
	ck := &clock{t: time.Unix(1_800_000_000, 0)}
	st := NewState(signing.Keyring{"halt-1": signing.Ed25519Public(pub)}, time.Second, ck.now)
	if err := st.Check(""); !errors.Is(err, ErrNoHeartbeat) {
		t.Fatalf("new state must start halted, got %v", err)
	}
	st.SetWatching(true)
	if !st.Beat(sg.value(t, SignKindBeat, &suryav1.Heartbeat{IssuedAtUnixMs: ck.now().UnixMilli()})) {
		t.Fatal("heartbeat rejected")
	}
	if err := st.Check(""); !errors.Is(err, ErrNotConfirmed) {
		t.Fatalf("without a RESUMED value: %v", err)
	}
	st.ApplyGlobal(sg.value(t, SignKind, global(resumed, 1, BootstrapIssue)), 0, false)
	if err := st.Check(""); err != nil {
		t.Fatalf("bootstrapped state halted: %v", err)
	}
	return st, sg, ck
}

func runCtx(run string) context.Context {
	ctx := tenancy.WithPrincipal(context.Background(), tenancy.Principal{
		Issuer: "i", Subject: "s", TenantID: tenantA, EnvironmentID: envA, EnvKind: "dev",
	})
	return tenancy.WithRun(ctx, run)
}

func TestRunHaltCancelsOnlyThatRun(t *testing.T) {
	st, sg, _ := live(t)
	a, stopA := st.BindRun(runCtx(runA))
	defer stopA()
	b, stopB := st.BindRun(runCtx(runB))
	defer stopB()
	st.ApplyRun(RunKey(tenantA, envA, runA), sg.value(t, SignKind, &suryav1.HaltPayload{
		Scope: suryav1.HaltScope_HALT_SCOPE_RUN, RunId: runA, Reason: "test",
	}), false)
	if !errors.Is(context.Cause(a), ErrRunHalted) || b.Err() != nil {
		t.Fatalf("run A cause %v, run B err %v", context.Cause(a), b.Err())
	}
	if err := st.Halted(runCtx(runA)); !errors.Is(err, ErrRunHalted) {
		t.Fatalf("Halted(A) = %v", err)
	}
	if err := st.Halted(runCtx(runB)); err != nil {
		t.Fatalf("Halted(B) = %v", err)
	}
	other := tenancy.WithRun(tenancy.WithPrincipal(context.Background(), tenancy.Principal{
		Issuer: "i", Subject: "s", TenantID: "33333333-3333-4333-8333-333333333333", EnvironmentID: envA, EnvKind: "dev",
	}), runA)
	if err := st.Halted(other); err != nil {
		t.Fatalf("the same run id in another tenant was halted: %v", err)
	}
	again, stop := st.BindRun(runCtx(runA))
	defer stop()
	if !errors.Is(context.Cause(again), ErrRunHalted) {
		t.Fatal("binding a halted run must return a cancelled context")
	}
	st.ApplyRun(RunKey(tenantA, envA, runA), nil, true) // delete is ignored: halts are terminal
	if err := st.Halted(runCtx(runA)); err == nil {
		t.Fatal("deleting a run halt lifted it")
	}
	st.ApplyRun(RunKey(tenantA, envA, runB), []byte("forged"), false)
	if !errors.Is(context.Cause(b), ErrRunHalted) {
		t.Fatal("an unverifiable run value must still halt that run")
	}
}

func TestGlobalFailClosed(t *testing.T) {
	cases := map[string]func(*testing.T, *State, signer){
		"halt": func(t *testing.T, st *State, sg signer) {
			st.ApplyGlobal(sg.value(t, SignKind, global(suryav1.HaltAction_HALT_ACTION_HALT, 2, "op")), 0, false)
		},
		"deleted": func(_ *testing.T, st *State, _ signer) { st.ApplyGlobal(nil, 0, true) },
		"garbage": func(_ *testing.T, st *State, _ signer) { st.ApplyGlobal([]byte{1, 2, 3}, 0, false) },
		"one confirmer": func(t *testing.T, st *State, sg signer) {
			st.ApplyGlobal(sg.value(t, SignKind, global(resumed, 2, "op", "a", "a")), 0, false)
		},
		"late bootstrap": func(t *testing.T, st *State, sg signer) {
			st.ApplyGlobal(sg.value(t, SignKind, global(resumed, 2, BootstrapIssue)), 0, false)
		},
		"run scope": func(t *testing.T, st *State, sg signer) {
			st.ApplyGlobal(sg.value(t, SignKind, &suryav1.HaltPayload{Scope: suryav1.HaltScope_HALT_SCOPE_RUN, Action: resumed, Seq: 2, ConfirmedBy: []string{"a", "b"}}), 0, false)
		},
		"forged key": func(t *testing.T, st *State, _ signer) {
			_, other := testnats.Key(t)
			st.ApplyGlobal(signer{"halt-1", other}.value(t, SignKind, global(resumed, 9, "x", "a", "b")), 0, false)
		},
		"wrong kind": func(t *testing.T, st *State, sg signer) {
			st.ApplyGlobal(sg.value(t, SignKindBeat, global(resumed, 9, "x", "a", "b")), 0, false)
		},
		"replay": func(t *testing.T, st *State, sg signer) {
			st.ApplyGlobal(sg.value(t, SignKind, global(suryav1.HaltAction_HALT_ACTION_HALT, 5, "op")), 0, false)
			st.ApplyGlobal(sg.value(t, SignKind, global(resumed, 4, "op", "a", "b")), 0, false)
		},
		"replay at a later revision": func(t *testing.T, st *State, sg signer) {
			// a fresh process: the old dual-confirmed value is the first one it sees
			st.ApplyGlobal(sg.value(t, SignKind, global(resumed, 4, "op", "a", "b")), 9, false)
		},
		"watch lost": func(_ *testing.T, st *State, _ signer) { st.SetWatching(false) },
	}
	for name, fn := range cases {
		t.Run(name, func(t *testing.T) {
			st, sg, _ := live(t)
			ctx, stop := st.BindRun(runCtx(runA))
			defer stop()
			fn(t, st, sg)
			if err := st.Check(""); !errors.Is(err, ErrHalted) {
				t.Fatalf("still running: %v", err)
			}
			if !errors.Is(context.Cause(ctx), ErrHalted) {
				t.Fatalf("bound context not cancelled: %v", context.Cause(ctx))
			}
		})
	}
}

func TestDualConfirmedResumeLifts(t *testing.T) {
	st, sg, _ := live(t)
	st.ApplyGlobal(sg.value(t, SignKind, global(suryav1.HaltAction_HALT_ACTION_HALT, 2, "op")), 0, false)
	if err := st.Check(""); !errors.Is(err, ErrGlobalHalt) {
		t.Fatalf("halt: %v", err)
	}
	st.ApplyGlobal(sg.value(t, SignKind, global(resumed, 3, "b", "a", "b")), 0, false)
	if err := st.Check(""); err != nil {
		t.Fatalf("dual-confirmed resume: %v", err)
	}
	st.ApplyGlobal(sg.value(t, SignKind, global(resumed, 3, "b", "a", "b")), 0, false) // redelivery
	if err := st.Check(""); err != nil {
		t.Fatalf("redelivered current value: %v", err)
	}
}

func TestHeartbeatExpiryFailsClosed(t *testing.T) {
	st, sg, ck := live(t)
	ctx, stop := st.BindRun(runCtx(runA))
	defer stop()
	ck.add(900 * time.Millisecond)
	st.Tick()
	if ctx.Err() != nil {
		t.Fatal("halted before the silence limit")
	}
	ck.add(200 * time.Millisecond)
	st.Tick()
	if !errors.Is(context.Cause(ctx), ErrNoHeartbeat) {
		t.Fatalf("after 1.1 s silence: %v", context.Cause(ctx))
	}
	old := sg.value(t, SignKindBeat, &suryav1.Heartbeat{IssuedAtUnixMs: ck.now().Add(-2 * time.Second).UnixMilli()})
	future := sg.value(t, SignKindBeat, &suryav1.Heartbeat{IssuedAtUnixMs: ck.now().Add(2 * time.Second).UnixMilli()})
	wrong := sg.value(t, SignKind, &suryav1.Heartbeat{IssuedAtUnixMs: ck.now().UnixMilli()})
	for name, raw := range map[string][]byte{"stale": old, "future": future, "wrong kind": wrong, "garbage": {9}} {
		if st.Beat(raw) {
			t.Errorf("%s heartbeat accepted", name)
		}
	}
	if !st.Beat(sg.value(t, SignKindBeat, &suryav1.Heartbeat{IssuedAtUnixMs: ck.now().UnixMilli()})) {
		t.Fatal("fresh heartbeat rejected")
	}
	if err := st.Check(""); err != nil {
		t.Fatalf("recovered heartbeat: %v", err)
	}
}

func TestBindReleaseAndNoRun(t *testing.T) {
	st, _, _ := live(t)
	ctx, stop := st.BindRun(context.Background()) // no principal, no run: global scope only
	stop()
	if !errors.Is(context.Cause(ctx), context.Canceled) || len(st.waiters) != 0 {
		t.Fatalf("stop must release the binding (%v, %d waiters)", context.Cause(ctx), len(st.waiters))
	}
	if RunKey("", envA, runA) != "" || tenancy.RunFrom(context.Background()) != "" {
		t.Fatal("empty scope must give an empty key")
	}
	if NewState(nil, 0, nil).maxSilence != time.Second {
		t.Fatal("default silence limit")
	}
	st.ApplyRun("not-a-run-key", nil, false)
	if len(st.runs) != 0 {
		t.Fatal("non-run key recorded")
	}
}

func TestHaltScopeTellsRunFromPlatform(t *testing.T) {
	if Scope(ErrRunHalted) != ScopeRun || !errors.Is(ErrRunHalted, ErrHalted) {
		t.Fatal("a run halt must carry scope run and still be a halt")
	}
	if Scope(fmt.Errorf("wrapped: %w", errors.Join(errors.New("x"), ErrRunHalted))) != ScopeRun {
		t.Fatal("scope lost through wrapping")
	}
	for _, err := range []error{ErrGlobalHalt, ErrNoHeartbeat, ErrNotConfirmed, errors.New("other")} {
		if Scope(err) != ScopePlatform {
			t.Fatalf("%v: scope %q, want platform", err, Scope(err))
		}
	}
}

// Synced latches once the state has had a watch, a signed global value and a heartbeat: a
// later global halt or heartbeat loss does not make the pod unready (the console must stay
// reachable to lift a halt), while a fresh process is not ready until then.
func TestSyncedLatches(t *testing.T) {
	pub, _ := testnats.Key(t)
	fresh := NewState(signing.Keyring{"halt-1": signing.Ed25519Public(pub)}, time.Second, nil)
	fresh.SetWatching(true)
	if fresh.Synced() {
		t.Fatal("synced without a global value or heartbeat")
	}
	st, sg, ck := live(t)
	if !st.Synced() {
		t.Fatal("running state not synced")
	}
	st.ApplyGlobal(sg.value(t, SignKind, global(suryav1.HaltAction_HALT_ACTION_HALT, 2, "ops")), 1, false)
	ck.add(10 * time.Second)
	st.SetWatching(false)
	if st.Check("") == nil || !st.Synced() {
		t.Fatal("a halted, silent state must stay halted and synced")
	}
}
