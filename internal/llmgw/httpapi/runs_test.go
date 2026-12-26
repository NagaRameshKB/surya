package httpapi

import (
	"context"
	"strings"
	"testing"

	"github.com/NagaRameshKB/surya/internal/llmgw"
	"github.com/NagaRameshKB/surya/internal/runs"
	"github.com/NagaRameshKB/surya/internal/tenancy"
)

type fakeRuns map[string]error

func (f fakeRuns) Check(_ context.Context, id string) error {
	if err, ok := f[id]; ok {
		return err
	}
	return runs.ErrNotFound
}

func (fakeRuns) Answered(context.Context, string) error { return nil }

func (fakeRuns) Halted(context.Context, string, string) error { return nil }

// noteRuns is a run registry that keeps, or cannot keep, the answers of an evaluation run.
type noteRuns struct {
	fakeRuns
	got []string
	err error
}

func (n *noteRuns) Answered(ctx context.Context, text string) error {
	n.got = append(n.got, tenancy.RunFrom(ctx)+": "+text)
	return n.err
}

// Every answer in a run is offered to the registry, which grades evaluation runs by it. One it
// cannot keep is not given: the agent would have an answer that the evaluation never sees.
func TestAnswersAreNoted(t *testing.T) {
	const own = "11111111-2222-4333-8444-555555555555"
	n := &noteRuns{fakeRuns: fakeRuns{own: nil}}
	h := New(&fakeInv{res: llmgw.Result{Response: llmgw.Response{Content: "hello"}}}, allow, quiet(), WithRuns(n))
	stream := `{"messages":[{"role":"user","content":"hi"}],"stream":true}`
	do(h, "POST", "/v1/chat/completions", "application/json", okBody) // outside a run: not noted
	for i, body := range []string{okBody, stream} {
		w := do(h, "POST", "/v1/chat/completions", "application/json", body, RunHeader, own)
		if w.Code != 200 || len(n.got) != i+1 || n.got[i] != own+": hello" {
			t.Fatalf("answer %d: %d, noted %q", i, w.Code, n.got)
		}
	}
	n.err = runs.ErrUnavailable
	if w := do(h, "POST", "/v1/chat/completions", "application/json", okBody, RunHeader, own); w.Code != 503 || strings.Contains(w.Body.String(), "hello") {
		t.Fatalf("unnoted answer given: %d %s", w.Code, w.Body)
	}
	if w := do(h, "POST", "/v1/chat/completions", "application/json", stream, RunHeader, own); strings.Contains(w.Body.String(), "[DONE]") {
		t.Fatalf("unnoted stream ended normally: %s", w.Body)
	}
}

// G1 of docs/design/client-adapters.md: a model call names its client run in X-Surya-Run-Id;
// only a confirmed run scopes the call (halts, per-run budget), anything else is refused.
func TestClientRunHeader(t *testing.T) {
	const own, down = "11111111-2222-4333-8444-555555555555", "99999999-2222-4333-8444-555555555555"
	inv := &fakeInv{}
	h := New(inv, allow, quiet(), WithRuns(fakeRuns{own: nil, down: runs.ErrUnavailable}))
	if w := do(h, "POST", "/v1/chat/completions", "application/json", okBody, RunHeader, own); w.Code != 200 || inv.run != own {
		t.Fatalf("own run: %d run %q", w.Code, inv.run)
	}
	inv.run = "unset"
	if w := do(h, "POST", "/v1/chat/completions", "application/json", okBody); w.Code != 200 || inv.run != "" {
		t.Fatalf("no run: %d run %q", w.Code, inv.run)
	}
	stream := `{"messages":[{"role":"user","content":"hi"}],"stream":true}`
	if w := do(h, "POST", "/v1/chat/completions", "application/json", stream, RunHeader, own); w.Code != 200 || inv.run != own {
		t.Fatalf("streamed call not scoped: %d %q", w.Code, inv.run)
	}
	inv.run = "unset"
	for id, want := range map[string]int{"00000000-0000-0000-0000-000000000000": 403, "x": 403, down: 503} {
		w := do(h, "POST", "/v1/chat/completions", "application/json", okBody, RunHeader, id)
		if w.Code != want || inv.run != "unset" || strings.Contains(w.Body.String(), "runs:") {
			t.Errorf("%s: %d %s (invoked: %v)", id, w.Code, w.Body, inv.run != "unset")
		}
	}
	// Without a run registry, naming a run is refused.
	if w := do(New(inv, allow, quiet()), "POST", "/v1/chat/completions", "application/json", okBody, RunHeader, own); w.Code != 403 {
		t.Fatalf("no registry: %d", w.Code)
	}
}
