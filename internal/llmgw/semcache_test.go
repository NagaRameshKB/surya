package llmgw

import "testing"

// A semantic hit must never cross an agent prompt, the quarantine flag or max_tokens: the
// context digest binds them as the exact key does (semantic cache advisory).
func TestSemanticHitStaysWithinPromptQuarantineAndLimit(t *testing.T) {
	f := newGW(t)
	f.gw.Embedder = fakeEmbed{}
	f.cache.semantic = true
	f.gw.Prompts = &fakePrompts{text: "Confidential triage prompt."}
	agent := userCall("what is the incident plan?")
	agent.Agent = "triage"
	if _, err := f.gw.Invoke(f.ctx, agent, nil); err != nil {
		t.Fatal(err)
	}
	same := userCall("what's the incident plan")
	same.Agent = "triage"
	if res, err := f.gw.Invoke(f.ctx, same, nil); err != nil || !res.CacheHit || !res.Semantic {
		t.Fatalf("same prompt, reworded question: want a semantic hit: %+v %v", res, err)
	}
	plain := userCall("what's the incident plan")
	quar := userCall("what's the incident plan")
	quar.Agent, quar.Quarantined = "triage", true
	short := userCall("what's the incident plan")
	short.Agent, short.MaxTokens = "triage", 16
	for name, c := range map[string]Call{"no agent": plain, "quarantined": quar, "max_tokens": short} {
		calls := f.local.Calls() + f.secure.Calls()
		res, err := f.gw.Invoke(f.ctx, c, nil)
		if err != nil || res.CacheHit || f.local.Calls()+f.secure.Calls() != calls+1 {
			t.Errorf("%s: served another context's answer from cache: %+v %v", name, res, err)
		}
	}
}
