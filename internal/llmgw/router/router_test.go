package router

import (
	"errors"
	"strings"
	"testing"

	suryav1 "github.com/NagaRameshKB/surya/gen/go/surya/v1"
)

const (
	small    = suryav1.ModelTier_MODEL_TIER_SMALL
	mid      = suryav1.ModelTier_MODEL_TIER_MID
	frontier = suryav1.ModelTier_MODEL_TIER_FRONTIER
)

func fleet() *Router {
	return &Router{Models: []Model{
		{Name: "llama-small", Tier: small, InPerMTok: 0, OutPerMTok: 0, ContextWindow: 32000, P50LatencyMS: 200},
		{Name: "qwen-mid", Tier: mid, InPerMTok: 300_000, OutPerMTok: 1_200_000, ContextWindow: 128000, P50LatencyMS: 600},
		{Name: "sonnet", Tier: mid, Hardened: true, InPerMTok: 2_000_000, OutPerMTok: 10_000_000, ContextWindow: 1_000_000, P50LatencyMS: 900},
		{Name: "opus", Tier: frontier, Hardened: true, InPerMTok: 4_000_000, OutPerMTok: 20_000_000, ContextWindow: 1_000_000, P50LatencyMS: 2500},
	}}
}

func names(ms []Model) string {
	var s []string
	for _, m := range ms {
		s = append(s, m.Name)
	}
	return strings.Join(s, ",")
}

const rich = 1_000_000_000

func TestComplexityTiers(t *testing.T) {
	if c := Complexity("what time is it", 1, 5); TierFor(c) != small {
		t.Fatalf("trivial %f", c)
	}
	hard := "Design the architecture step by step, analyze the trade-off and derive a threat model:\n```go\nfunc main() {}\n```"
	if c := Complexity(hard, 4, 3000); TierFor(c) != frontier {
		t.Fatalf("hard %f", c)
	}
	if c := Complexity("compare these two options", 2, 2500); TierFor(c) != mid {
		t.Fatalf("mid %f", c)
	}
	if Complexity(strings.Repeat("analyze design prove ", 100), 50, 1e6) > 1 {
		t.Fatal("score must be bounded")
	}
}

func TestRouteByComplexityCheapestFirst(t *testing.T) {
	d, err := fleet().Route(Input{Text: "compare these two options", Turns: 2, EstInTokens: 2500, MaxTokens: 500, Headroom: rich})
	if err != nil || d.Tier != mid || names(d.Candidates) != "qwen-mid,sonnet,llama-small" {
		t.Fatalf("%+v %v", names(d.Candidates), err)
	}
	if d.Reserve != Cost(fleet().Models[2], 2500, 500) {
		t.Fatalf("reserve must be the worst case across candidates: %d", d.Reserve)
	}
}

func TestTaintedOnlyHardened(t *testing.T) {
	d, err := fleet().Route(Input{Text: "hi", EstInTokens: 10, MaxTokens: 10, Tainted: true, Headroom: rich})
	if err != nil || names(d.Candidates) != "sonnet" {
		t.Fatalf("tainted routed to %s (%v)", names(d.Candidates), err)
	}
	d, _ = fleet().Route(Input{Text: "hi", EstInTokens: 10, MaxTokens: 10, Tainted: true, Quarantined: true, Headroom: rich})
	if names(d.Candidates) != "llama-small" {
		t.Fatalf("quarantined: %s", names(d.Candidates))
	}
	r := &Router{Models: fleet().Models[:2]} // no hardened model configured
	if _, err := r.Route(Input{Text: "hi", Tainted: true, Headroom: rich}); !errors.Is(err, ErrNoCandidate) {
		t.Fatalf("must fail closed, got %v", err)
	}
	if _, err := fleet().Route(Input{Text: "hi", Tainted: true, Pinned: "qwen-mid", Headroom: rich}); !errors.Is(err, ErrNoCandidate) {
		t.Fatalf("pinning must not bypass trust: %v", err)
	}
}

func TestBudgetStepsDownThenDenies(t *testing.T) {
	in := Input{Text: strings.Repeat("analyze design prove ", 50), Turns: 3, EstInTokens: 4000, MaxTokens: 4000}
	in.Headroom = Cost(fleet().Models[1], 4000, 4000) // affords qwen-mid but not sonnet/opus
	d, err := fleet().Route(in)
	if err != nil || d.Tier != mid || names(d.Candidates) != "qwen-mid,llama-small" {
		t.Fatalf("%s %v", names(d.Candidates), err)
	}
	in.Tainted, in.Headroom = true, 1
	if _, err := fleet().Route(in); !errors.Is(err, ErrBudget) {
		t.Fatalf("want ErrBudget, got %v", err)
	}
}

func TestSLAContextPinAndMinTier(t *testing.T) {
	d, _ := fleet().Route(Input{Text: "x", EstInTokens: 10, MaxTokens: 10, Headroom: rich, MinTier: frontier, SLAms: 1000})
	if d.Tier != mid { // opus misses the SLA, the next tier down meets it
		t.Fatalf("SLA: %v %s", d.Tier, names(d.Candidates))
	}
	d, _ = fleet().Route(Input{Text: "x", EstInTokens: 100_000, MaxTokens: 10, Headroom: rich})
	if names(d.Candidates)[:6] != "qwen-m" { // small's 32k window is too small, moves up
		t.Fatalf("context: %s", names(d.Candidates))
	}
	d, _ = fleet().Route(Input{Text: "x", Pinned: "opus", Headroom: rich})
	if names(d.Candidates) != "opus" {
		t.Fatalf("pin: %s", names(d.Candidates))
	}
	if _, err := (&Router{}).Route(Input{}); !errors.Is(err, ErrNoCandidate) {
		t.Fatal(err)
	}
	if Cost(Model{InPerMTok: 1, OutPerMTok: 1}, 1, 1) != 2 {
		t.Fatal("cost must round up")
	}
}

func TestForcedToolSkipsModelsThatRefuseIt(t *testing.T) {
	r := fleet()
	r.Models[2].NoForcedTool, r.Models[3].NoForcedTool = true, true
	in := Input{Text: "hi", MinTier: frontier, ForcedTool: true, Headroom: rich}
	if d, err := r.Route(in); err != nil || names(d.Candidates) != "qwen-mid,llama-small" {
		t.Fatalf("forced: %s %v", names(d.Candidates), err)
	}
	in.Pinned = "opus"
	if _, err := r.Route(in); !errors.Is(err, ErrForcedTool) {
		t.Fatalf("pinned: %v", err)
	}
	in.Pinned = "nope" // not the tool choice's fault
	if _, err := r.Route(in); !errors.Is(err, ErrNoCandidate) {
		t.Fatalf("unknown model: %v", err)
	}
	in.Pinned, in.ForcedTool = "opus", false
	if d, err := r.Route(in); err != nil || names(d.Candidates) != "opus" {
		t.Fatalf("not forced: %s %v", names(d.Candidates), err)
	}
}
