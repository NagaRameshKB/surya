package httpapi

import (
	"context"
	"errors"
	"strings"
	"testing"

	"github.com/NagaRameshKB/surya/internal/killswitch"
	"github.com/NagaRameshKB/surya/internal/llmgw"
	"github.com/NagaRameshKB/surya/internal/runs"
)

// haltRuns records the client runs that the gateway ended as halted.
type haltRuns struct {
	fakeRuns
	ended []string
	err   error
}

func (h *haltRuns) Halted(_ context.Context, id, scope string) error {
	h.ended = append(h.ended, id+" "+scope)
	return h.err
}

// D1 of docs/design/client-adapters.md: a halt is final. A model call of a client run that the
// kill switch refuses, or stops mid-stream, ends the run as halted with the halt's scope; the run's
// later calls get halted with scope run, without reaching a model.
func TestHaltEndsClientRunOnSuryaGW(t *testing.T) {
	const own, gone = "11111111-2222-4333-8444-555555555555", "22222222-2222-4333-8444-555555555555"
	reg := &haltRuns{fakeRuns: fakeRuns{own: nil, gone: errors.Join(runs.ErrHalted, killswitch.ErrRunHalted)}}
	inv := &fakeInv{err: errors.Join(llmgw.ErrHalted, killswitch.ErrGlobalHalt)}
	h := New(inv, allow, quiet(), WithRuns(reg))
	chat := func(body string, header ...string) (int, string) {
		w := do(h, "POST", "/v1/chat/completions", "application/json", body, header...)
		return w.Code, w.Body.String()
	}
	if code, body := chat(okBody, RunHeader, own); code != 503 || !strings.Contains(body, `"scope":"platform"`) ||
		len(reg.ended) != 1 || reg.ended[0] != own+" platform" {
		t.Fatalf("platform halt: %d %s, ended %q", code, body, reg.ended)
	}
	if chat(okBody); len(reg.ended) != 1 {
		t.Fatalf("a call outside a run ended a run: %q", reg.ended)
	}
	inv.err = llmgw.ErrUnavailable
	if chat(okBody, RunHeader, own); len(reg.ended) != 1 {
		t.Fatalf("an outage ended the run: %q", reg.ended)
	}
	inv.err, inv.deltas, inv.midErr = nil, []string{"par"}, errors.Join(llmgw.ErrHalted, killswitch.ErrRunHalted)
	stream := `{"messages":[{"role":"user","content":"hi"}],"stream":true}`
	if _, body := chat(stream, RunHeader, own); !strings.Contains(body, `"scope":"run"`) || strings.Contains(body, "[DONE]") ||
		len(reg.ended) != 2 || reg.ended[1] != own+" run" {
		t.Fatalf("halt mid-stream: %s, ended %q", body, reg.ended)
	}
	// Recording the halted run fails: the call is refused all the same.
	inv.deltas, inv.midErr, inv.err, reg.err = nil, nil, errors.Join(llmgw.ErrHalted, killswitch.ErrRunHalted), runs.ErrUnavailable
	if code, body := chat(okBody, RunHeader, own); code != 503 || !strings.Contains(body, `"type":"halted"`) {
		t.Fatalf("unrecorded halt: %d %s", code, body)
	}
	// A run that an earlier halt ended: halted, scope run, and no model is asked.
	inv.err, inv.run = nil, "unset"
	if code, body := chat(okBody, RunHeader, gone); code != 503 || !strings.Contains(body, `"scope":"run"`) || inv.run != "unset" {
		t.Fatalf("halted run: %d %s (invoked %v)", code, body, inv.run != "unset")
	}
}
