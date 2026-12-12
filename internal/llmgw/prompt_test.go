package llmgw

import (
	"context"
	"errors"
	"strings"
	"testing"

	"github.com/NagaRameshKB/surya/internal/registry/prompts"
)

type fakePrompts struct {
	text string
	err  error
	n    int
}

func (f *fakePrompts) Load(_ context.Context, agent string) (prompts.Prompt, error) {
	f.n++
	return prompts.Prompt{Agent: agent, Text: f.text, SHA256: strings.Repeat(string(f.text[0]), 64)}, f.err
}

func TestAgentPromptIsVerifiedOnEveryCall(t *testing.T) {
	f := newGW(t)
	c := userCall("is checkout healthy?")
	c.Agent = "triage"
	if _, err := f.gw.Invoke(f.ctx, c, nil); !errors.Is(err, ErrForbidden) {
		t.Fatalf("no loader configured: %v", err)
	}
	fp := &fakePrompts{text: "You are triage."}
	f.gw.Prompts = fp
	res, err := f.gw.Invoke(f.ctx, c, nil)
	if err != nil || f.local.last.System != "You are triage." {
		t.Fatalf("%+v %v sys=%q", res, err, f.local.last.System)
	}
	ev := f.audit.events[0].ev.Payload
	if ev["agent"] != "triage" || ev["prompt_sha256"] == "" {
		t.Fatalf("audit %v", ev)
	}
	// A cached answer is still served only after a fresh verification.
	if _, err := f.gw.Invoke(f.ctx, c, nil); err != nil || fp.n != 2 {
		t.Fatalf("loads=%d %v", fp.n, err)
	}
	// A different prompt is a different cache partition.
	other := *f.gw
	other.Prompts = &fakePrompts{text: "Different prompt."}
	calls := f.local.Calls()
	if res, err := other.Invoke(f.ctx, c, nil); err != nil || res.CacheHit || f.local.Calls() != calls+1 {
		t.Fatalf("prompt change served from cache: %+v %v", res, err)
	}
	// Tainted input keeps the agent prompt and adds the spotlighting preamble.
	c.Messages = append(c.Messages, Message{Role: RoleTool, Content: "metrics"})
	if _, err := f.gw.Invoke(f.ctx, c, nil); err != nil {
		t.Fatal(err)
	}
	if s := f.secure.last.System; !strings.HasPrefix(s, "You are triage.") || !strings.HasSuffix(s, untrustedPreamble) {
		t.Fatalf("tainted system %q", s)
	}
	// Verification failure: 403 path, and the provider is never called.
	fp.err = prompts.ErrUnverified
	before := f.local.Calls() + f.secure.Calls()
	if _, err := f.gw.Invoke(f.ctx, c, nil); !errors.Is(err, ErrForbidden) || !errors.Is(err, prompts.ErrUnverified) {
		t.Fatalf("unverified: %v", err)
	}
	if f.local.Calls()+f.secure.Calls() != before {
		t.Fatal("model called with an unverified prompt")
	}
}
