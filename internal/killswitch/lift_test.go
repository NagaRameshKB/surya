package killswitch

import (
	"context"
	"errors"
	"testing"
	"time"

	"github.com/NagaRameshKB/surya/internal/authz"
	"github.com/NagaRameshKB/surya/internal/registry/signing"
	"github.com/NagaRameshKB/surya/internal/testnats"
)

type allowAll struct{}

func (allowAll) Decide(context.Context, string, authz.Resource) (authz.Decision, error) {
	return authz.Decision{Allow: true}, nil
}

// TestLiftControlsHoldWithoutPolicy: the controller itself refuses a self-confirmed lift,
// even under a policy that would allow it (defence in depth beside the Rego rule).
func TestLiftControlsHoldWithoutPolicy(t *testing.T) {
	r := newRig(t, true)
	pub, priv := testnats.Key(t)
	lax, err := NewController(context.Background(), r.nc, Config{
		ID: "lax", KeyID: "lax-1", Key: signing.Ed25519Private(priv), Authz: allowAll{}, Audit: r.au, Trusted: signing.Keyring{"lax-1": signing.Ed25519Public(pub)},
	})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(lax.Close)
	ops1 := op("ops1", "prod", "mfa", "platform_operator")
	lr, err := lax.RequestLift(ops1, "resolved")
	if err != nil {
		t.Fatal(err)
	}
	if err := lax.ConfirmLift(ops1, lr.ID); !errors.Is(err, ErrForbidden) {
		t.Fatalf("self-confirmed lift under an allow-all policy: %v", err)
	}
}

// TestLiftAbortsWhenAuditFails: invariant 7 holds for lifting; a halt stays in force.
func TestLiftAbortsWhenAuditFails(t *testing.T) {
	r := newRig(t, true)
	waitFor(t, "running", 3*time.Second, running(r))
	if _, err := r.ctl.HaltGlobal(op("ops1", "prod", "mfa", "platform_operator"), "incident"); err != nil {
		t.Fatal(err)
	}
	waitFor(t, "halted", time.Second, func() bool { return r.sw.Check("") != nil })
	lr, err := r.ctl.RequestLift(op("ops1", "prod", "mfa", "platform_operator"), "resolved")
	if err != nil {
		t.Fatal(err)
	}
	r.au.fail.Store(true)
	ops2 := op("ops2", "prod", "mfa", "platform_operator")
	if err := r.ctl.ConfirmLift(ops2, lr.ID); !errors.Is(err, ErrUnavailable) {
		t.Fatalf("lift without audit: %v", err)
	}
	time.Sleep(150 * time.Millisecond)
	if r.sw.Check("") == nil {
		t.Fatal("platform resumed without an audit record")
	}
	r.au.fail.Store(false)
	if err := r.ctl.ConfirmLift(ops2, lr.ID); err != nil {
		t.Fatalf("retry after audit recovered: %v", err)
	}
	waitFor(t, "resume", time.Second, running(r))
}
