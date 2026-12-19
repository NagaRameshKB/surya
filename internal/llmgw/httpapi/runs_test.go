package httpapi

import (
	"context"
	"strings"
	"testing"

	"github.com/NagaRameshKB/surya/internal/runs"
)

type fakeRuns map[string]error

func (f fakeRuns) Check(_ context.Context, id string) error {
	if err, ok := f[id]; ok {
		return err
	}
	return runs.ErrNotFound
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
