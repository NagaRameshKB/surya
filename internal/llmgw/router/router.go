package router

import (
	"cmp"
	"errors"
	"slices"

	suryav1 "github.com/NagaRameshKB/surya/gen/go/surya/v1"
)

// Model is a routable model as loaded from gateway configuration.
type Model struct {
	Name          string
	Tier          suryav1.ModelTier
	Hardened      bool // passed the prompt-injection evaluation suite
	InPerMTok     int64
	OutPerMTok    int64
	ContextWindow int64
	P50LatencyMS  int64
	NoForcedTool  bool // refuses requests that force a tool choice
}

// Input is everything the router may consider. It never sees tenant identity.
type Input struct {
	Text        string // concatenated content, for complexity scoring only
	Turns       int
	EstInTokens int64
	MaxTokens   int64
	Tainted     bool  // contains tool output or other untrusted external content
	Quarantined bool  // the caller will treat the output as inert data (no tools, no actions)
	SLAms       int64 // 0 = no latency requirement
	Headroom    int64 // remaining budget in micro-USD
	MinTier     suryav1.ModelTier
	ForcedTool  bool   // the request makes the model call a tool
	Pinned      string // explicit model name; "" or "auto" routes freely
}

// Decision is the routed plan: candidates in failover order.
type Decision struct {
	Candidates []Model
	Tier       suryav1.ModelTier
	Complexity float64
	Reserve    int64 // worst-case cost across candidates, held against the budget
}

// Errors.
var (
	ErrNoCandidate = errors.New("router: no eligible model")
	ErrForcedTool  = errors.New("router: no eligible model accepts a forced tool choice")
	ErrBudget      = errors.New("router: no eligible model fits the remaining budget")
)

// Router holds the configured models.
type Router struct {
	Models []Model
}

// Cost is the cost in micro-USD of the given token counts on m, rounded up.
func Cost(m Model, in, out int64) int64 {
	return ceilDiv(in*m.InPerMTok, 1_000_000) + ceilDiv(out*m.OutPerMTok, 1_000_000)
}

func ceilDiv(a, b int64) int64 { return (a + b - 1) / b }

// TierFor maps a complexity score to a tier.
func TierFor(c float64) suryav1.ModelTier {
	switch {
	case c >= 0.7:
		return suryav1.ModelTier_MODEL_TIER_FRONTIER
	case c >= 0.35:
		return suryav1.ModelTier_MODEL_TIER_MID
	}
	return suryav1.ModelTier_MODEL_TIER_SMALL
}

// tierOrder is the desired tier, then cheaper tiers, then (only if nothing cheaper exists)
// more capable ones.
func tierOrder(t suryav1.ModelTier) []suryav1.ModelTier {
	order := []suryav1.ModelTier{t}
	for x := t - 1; x >= suryav1.ModelTier_MODEL_TIER_SMALL; x-- {
		order = append(order, x)
	}
	for x := t + 1; x <= suryav1.ModelTier_MODEL_TIER_FRONTIER; x++ {
		order = append(order, x)
	}
	return order
}

func (r *Router) eligible(in Input) []Model {
	var out []Model
	for _, m := range r.Models {
		if in.Tainted && !in.Quarantined && !m.Hardened {
			continue // invariant 10: never route untrusted content to a non-hardened model
		}
		if m.ContextWindow < in.EstInTokens+in.MaxTokens {
			continue
		}
		if in.ForcedTool && m.NoForcedTool {
			continue
		}
		if in.Pinned != "" && in.Pinned != "auto" && m.Name != in.Pinned {
			continue
		}
		out = append(out, m)
	}
	return out
}

// Route returns the ordered candidates for in.
func (r *Router) Route(in Input) (Decision, error) {
	d := Decision{Complexity: Complexity(in.Text, in.Turns, in.EstInTokens)}
	want := TierFor(d.Complexity)
	if in.MinTier > want {
		want = in.MinTier
	}
	models := r.eligible(in)
	if len(models) == 0 {
		if in.ForcedTool {
			in.ForcedTool = false
			if len(r.eligible(in)) > 0 {
				return d, ErrForcedTool // tell the caller what to change
			}
		}
		return d, ErrNoCandidate
	}
	worst := func(m Model) int64 { return Cost(m, in.EstInTokens, in.MaxTokens) }
	budgetBlocked := false
	order := tierOrder(want)
	for i, t := range order {
		primary := r.pick(models, t, in, worst, &budgetBlocked)
		if len(primary) == 0 {
			continue
		}
		d.Tier, d.Candidates = t, primary
		if i+1 < len(order) && order[i+1] < t { // cheaper tier as extra failover
			d.Candidates = append(d.Candidates, r.pick(models, order[i+1], in, worst, &budgetBlocked)...)
		}
		for _, m := range d.Candidates {
			d.Reserve = max(d.Reserve, worst(m))
		}
		return d, nil
	}
	if budgetBlocked {
		return d, ErrBudget
	}
	return d, ErrNoCandidate
}

// pick returns tier t's models that meet the SLA and fit the budget, cheapest first.
func (r *Router) pick(models []Model, t suryav1.ModelTier, in Input, worst func(Model) int64, blocked *bool) []Model {
	var out []Model
	for _, m := range models {
		if m.Tier != t || (in.SLAms > 0 && m.P50LatencyMS > in.SLAms) {
			continue
		}
		if worst(m) > in.Headroom {
			*blocked = true
			continue
		}
		out = append(out, m)
	}
	slices.SortStableFunc(out, func(a, b Model) int {
		return cmp.Compare(worst(a), worst(b))
	})
	return out
}
