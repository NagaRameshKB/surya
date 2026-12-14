package killswitch

import (
	"context"
	"errors"
	"testing"
	"time"

	"github.com/nats-io/nats.go/jetstream"

	"github.com/NagaRameshKB/surya/internal/testnats"
)

// TestReplayedResumeKeepsRestartedProcessHalted: an old signed RESUMED value (here the
// bootstrap value, still in the bucket's history) written again during a global halt must not
// lift the halt, neither for a running process nor for one that starts afterwards and has no
// memory of earlier sequence numbers. A genuine dual-confirmed lift still works afterwards,
// even after the key was deleted.
func TestReplayedResumeKeepsRestartedProcessHalted(t *testing.T) {
	r := newRig(t, true)
	waitFor(t, "running", 3*time.Second, running(r))
	ctx := context.Background()
	js, err := jetstream.New(r.nc)
	if err != nil {
		t.Fatal(err)
	}
	kv, err := js.KeyValue(ctx, BucketGlobal)
	if err != nil {
		t.Fatal(err)
	}
	hist, err := kv.History(ctx, KeyGlobal)
	if err != nil || len(hist) == 0 {
		t.Fatalf("history: %v", err)
	}
	bootstrap := hist[0].Value()

	if _, err := r.ctl.HaltGlobal(op("ops1", "prod", "mfa", "platform_operator"), "incident"); err != nil {
		t.Fatal(err)
	}
	waitFor(t, "halted", time.Second, func() bool { return r.sw.Check("") != nil })

	if _, err := kv.Put(ctx, KeyGlobal, bootstrap); err != nil { // the replay
		t.Fatal(err)
	}
	time.Sleep(150 * time.Millisecond)
	if r.sw.Check("") == nil {
		t.Fatal("running process resumed on a replayed RESUMED value")
	}
	fresh, err := Start(testnats.Conn(t, r.srv), NewState(r.keys, time.Second, nil), nil)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(fresh.Close)
	time.Sleep(300 * time.Millisecond) // watch caught up and a heartbeat arrived
	if err := fresh.Check(""); !errors.Is(err, ErrHalted) {
		t.Fatalf("restarted process accepted a replayed RESUMED value: %v", err)
	}

	if err := kv.Delete(ctx, KeyGlobal); err != nil { // stream sequence moves on, key gone
		t.Fatal(err)
	}
	lr, err := r.ctl.RequestLift(op("ops1", "prod", "mfa", "platform_operator"), "resolved")
	if err != nil {
		t.Fatal(err)
	}
	if err := r.ctl.ConfirmLift(op("ops2", "prod", "mfa", "platform_operator"), lr.ID); err != nil {
		t.Fatal(err)
	}
	waitFor(t, "genuine lift on the old process", time.Second, running(r))
	waitFor(t, "genuine lift on the restarted process", time.Second, func() bool { return fresh.Check("") == nil })
}
