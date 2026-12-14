package hitl_test

import (
	"context"
	"errors"
	"strings"
	"testing"

	"github.com/NagaRameshKB/surya/internal/orchestrator/hitl"
)

func TestPreviewRedactsAndBounds(t *testing.T) {
	got := hitl.Preview([]byte(`{"service":"checkout","notify":"ops@example.com","nested":{"key":"sk-abcdefghijklmnopqrstu"}}`))
	if strings.Contains(got, "ops@example.com") || strings.Contains(got, "sk-abcdefghijklmnop") || !strings.Contains(got, `"service":"checkout"`) {
		t.Fatalf("preview %s", got)
	}
	for _, in := range []string{"", "[1,2]", "null", "not json"} {
		if got := hitl.Preview([]byte(in)); got != "{}" {
			t.Fatalf("%q: %s", in, got)
		}
	}
	if got := hitl.Preview([]byte(`{"blob":"` + strings.Repeat("a", 9000) + `"}`)); !strings.Contains(got, "_omitted") {
		t.Fatalf("oversized: %.40s", got)
	}
}

func TestApprovalCarriesPreview(t *testing.T) {
	e := newEnv(t)
	id, err := e.st.Request(e.requester, "demo-ops", "demo-ops/restart_service", digest, "alice", "",
		[]byte(`{"service":"checkout","owner":"bob@example.com"}`))
	if err != nil {
		t.Fatal(err)
	}
	// Not a reviewer: the redacted preview only.
	a, err := e.st.Get(e.as("dev", "dev", "carol", "pwd", "operator"), id)
	if err != nil || !a.ArgsRedacted || !strings.Contains(string(a.Args), "checkout") || strings.Contains(string(a.Args), "bob@example.com") {
		t.Fatalf("approval %s %v", a.Args, err)
	}
}

// A reviewer sees exactly what they approve: two calls that differ only in a redacted value
// must not look the same to the person deciding them (HITL preview advisory).
func TestReviewerSeesExactArguments(t *testing.T) {
	e := newEnv(t)
	ids := map[string]string{}
	for _, to := range []string{"ops@example.com", "attacker@example.net"} {
		id, err := e.st.Request(e.requester, "demo-ops", "demo-ops/notify", digest, "alice", "",
			[]byte(`{"service":"checkout","to":"`+to+`"}`))
		if err != nil {
			t.Fatal(err)
		}
		ids[to] = id
	}
	reviewer := e.as("dev", "dev", "bob", "pwd", "hitl_reviewer")
	for to, id := range ids {
		a, err := e.st.Get(reviewer, id)
		if err != nil || a.ArgsRedacted || !strings.Contains(string(a.Args), to) {
			t.Fatalf("reviewer view of %s: %s redacted=%v %v", to, a.Args, a.ArgsRedacted, err)
		}
	}
	pend, err := e.st.Pending(reviewer)
	if err != nil || len(pend) != 2 || pend[0].ArgsRedacted || pend[1].ArgsRedacted {
		t.Fatalf("pending for reviewer: %+v %v", pend, err)
	}
	// Who cannot decide here sees the redacted preview: a prod reviewer without MFA, an
	// operator, and nobody at all when the policy cannot be evaluated.
	pid, err := e.st.Request(e.as("prod", "prod", "alice", "pwd", "operator"), "demo-ops", "demo-ops/notify", digest, "alice", "",
		[]byte(`{"to":"ops@example.com"}`))
	if err != nil {
		t.Fatal(err)
	}
	if a, err := e.st.Get(e.as("prod", "prod", "bob", "pwd", "hitl_reviewer"), pid); err != nil || !a.ArgsRedacted {
		t.Fatalf("prod reviewer without MFA: %+v %v", a, err)
	}
	if a, err := e.st.Get(e.as("prod", "prod", "bob", "mfa", "hitl_reviewer"), pid); err != nil || a.ArgsRedacted {
		t.Fatalf("prod reviewer with MFA: %+v %v", a, err)
	}
	for name, ctx := range map[string]context.Context{"operator": e.as("dev", "dev", "carol", "pwd", "operator")} {
		l, err := e.st.Pending(ctx)
		if err != nil || len(l) != 2 || !l[0].ArgsRedacted || strings.Contains(string(l[0].Args), "@example") {
			t.Fatalf("%s: %+v %v", name, l, err)
		}
	}
	e.st.Authz = nil
	if _, err := e.st.Get(reviewer, ids["ops@example.com"]); !errors.Is(err, hitl.ErrForbidden) {
		t.Fatalf("no policy: %v", err)
	}
}

func TestOversizedGatedCallIsRefused(t *testing.T) {
	e := newEnv(t)
	big := []byte(`{"blob":"` + strings.Repeat("a", hitl.MaxPreview) + `"}`)
	if _, err := e.st.Request(e.requester, "demo-ops", "demo-ops/restart_service", digest, "alice", "", big); !errors.Is(err, hitl.ErrTooLarge) {
		t.Fatalf("oversized arguments opened an approval: %v", err)
	}
	if l, err := e.st.Pending(e.requester); err != nil || len(l) != 0 {
		t.Fatalf("pending %v %v", l, err)
	}
	// Non-object arguments are not kept; the preview is {} for everyone.
	id, err := e.st.Request(e.requester, "demo-ops", "demo-ops/restart_service", digest, "alice", "", []byte(`[1]`))
	if err != nil {
		t.Fatal(err)
	}
	if a, err := e.st.Get(e.as("dev", "dev", "bob", "pwd", "hitl_reviewer"), id); err != nil || string(a.Args) != "{}" {
		t.Fatalf("%s %v", a.Args, err)
	}
}

// The inbox is for principals granted hitl.read; a viewer or developer sees nothing of it
// (approvals inbox advisory, L2).
func TestApprovalsInboxNeedsHITLRead(t *testing.T) {
	e := newEnv(t)
	id, err := e.st.Request(e.requester, "demo-ops", "demo-ops/restart_service", digest, "alice", "", []byte(`{"service":"x"}`))
	if err != nil {
		t.Fatal(err)
	}
	for _, role := range []string{"viewer", "developer"} {
		ctx := e.as("dev", "dev", "carol", "mfa", role)
		if _, err := e.st.Pending(ctx); !errors.Is(err, hitl.ErrForbidden) {
			t.Errorf("%s listed approvals: %v", role, err)
		}
		if _, err := e.st.Get(ctx, id); !errors.Is(err, hitl.ErrForbidden) {
			t.Errorf("%s read an approval: %v", role, err)
		}
	}
	if _, err := e.st.Pending(context.Background()); !errors.Is(err, hitl.ErrForbidden) {
		t.Errorf("no principal: %v", err)
	}
}
