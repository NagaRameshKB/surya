package llmgw

import (
	"strings"
	"testing"
)

// The input estimate behind routing and the budget reservation counts the system prompt: a
// long agent prompt is never routed to a model whose context window it overflows, nor
// reserved as if it cost nothing (budget estimate advisory, L11).
func TestEstimateCountsTheSystemPrompt(t *testing.T) {
	f := newGW(t)
	f.gw.Prompts = &fakePrompts{text: strings.Repeat("You are triage. ", 7500)} // ~120 KB
	c := userCall("is checkout healthy?")
	c.Agent = "triage"
	res, err := f.gw.Invoke(f.ctx, c, nil)
	if err != nil {
		t.Fatal(err)
	}
	if res.Served != "secure" || f.local.Calls() != 0 {
		t.Fatalf("a prompt larger than the local context window was routed to %s", res.Served)
	}
	if r, _ := f.audit.events[0].ev.Payload["reserved_micro_usd"].(int64); r < 80_000 { // >= 40k tokens at 2 USD/Mtok
		t.Fatalf("reservation ignores the system prompt: %v", f.audit.events[0].ev.Payload["reserved_micro_usd"])
	}
}
