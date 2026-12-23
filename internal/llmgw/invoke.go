package llmgw

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"strings"

	suryav1 "github.com/NagaRameshKB/surya/gen/go/surya/v1"
	"github.com/NagaRameshKB/surya/internal/audit"
	"github.com/NagaRameshKB/surya/internal/authz"
	"github.com/NagaRameshKB/surya/internal/llmgw/budget"
	"github.com/NagaRameshKB/surya/internal/llmgw/cache"
	"github.com/NagaRameshKB/surya/internal/llmgw/router"
	"github.com/NagaRameshKB/surya/internal/tenancy"
)

type prepared struct {
	model     string
	msgs      []Message
	maxTokens int
	tainted   bool
	canonical []byte
	digest    string
	text      string
	system    string // verified agent prompt, trusted channel
	promptSHA string
	quar      bool // caller treats the output as inert data
	tools     []ToolDef
	choice    string
}

func (g *Gateway) prepare(ctx context.Context, c Call) (prepared, error) {
	msgs, toolTaint, err := normalize(c.Messages)
	if err != nil {
		return prepared{}, err
	}
	tools, err := validateTools(c.Tools, c.ToolChoice)
	if err != nil {
		return prepared{}, err
	}
	p := prepared{
		model: c.Model, msgs: msgs, maxTokens: c.MaxTokens, tainted: c.Tainted || toolTaint, quar: c.Quarantined,
		tools: tools, choice: c.ToolChoice,
	}
	if c.Agent != "" {
		if g.Prompts == nil {
			return prepared{}, fmt.Errorf("%w: agent prompts are not configured", ErrForbidden)
		}
		pr, err := g.Prompts.Load(ctx, c.Agent)
		if err != nil {
			return prepared{}, fmt.Errorf("%w: system prompt for %q unavailable: %w", ErrForbidden, c.Agent, err)
		}
		p.system, p.promptSHA = pr.Text, pr.SHA256
		if c.PromptSHA256 != "" && c.PromptSHA256 != pr.SHA256 {
			return prepared{}, fmt.Errorf("%w: system prompt for %q changed during the run", ErrForbidden, c.Agent)
		}
	} else if c.PromptSHA256 != "" {
		return prepared{}, fmt.Errorf("%w: a prompt pin needs an agent", ErrBadRequest)
	}
	if p.model == "" {
		p.model = "auto"
	}
	if p.maxTokens == 0 {
		p.maxTokens = g.DefaultMaxTokens
	}
	if p.maxTokens < 1 || p.maxTokens > g.MaxTokensCap {
		return prepared{}, fmt.Errorf("%w: max_tokens must be 1..%d", ErrBadRequest, g.MaxTokensCap)
	}
	p.canonical, err = json.Marshal(struct {
		Model     string    `json:"model"`
		MaxTokens int       `json:"max_tokens"`
		Messages  []Message `json:"messages"`
		Quar      bool      `json:"quarantined"`
		Prompt    string    `json:"prompt_sha256,omitempty"`
		Tools     []ToolDef `json:"tools,omitempty"`
		Choice    string    `json:"tool_choice,omitempty"`
	}{p.model, p.maxTokens, p.msgs, c.Quarantined, p.promptSHA, p.tools, p.choice})
	if err != nil {
		return prepared{}, err
	}
	sum := sha256.Sum256(p.canonical)
	p.digest = hex.EncodeToString(sum[:])
	var b strings.Builder
	for _, m := range p.msgs {
		b.WriteString(m.Content)
		b.WriteByte('\n')
		for _, tc := range m.ToolCalls {
			b.WriteString(tc.Name + " " + tc.Arguments + "\n")
		}
	}
	for _, t := range p.tools { // offered tools are input tokens too (estimate and routing)
		b.WriteString(t.Name + " " + t.Description + " " + string(t.Parameters) + "\n")
	}
	p.text = b.String()
	return p, nil
}

func (g *Gateway) authorize(ctx context.Context, pr tenancy.Principal) error {
	d, err := g.Authz.Decide(ctx, "llm.invoke", authz.Resource{
		TenantID: pr.TenantID, EnvironmentID: pr.EnvironmentID, EnvKind: pr.EnvKind,
	})
	if err != nil {
		return errors.Join(ErrUnavailable, err)
	}
	if !d.Allow {
		return fmt.Errorf("%w: %v", ErrForbidden, d.Reasons)
	}
	return nil
}

// Invoke runs one governed model call. emit is nil for non-streaming calls.
func (g *Gateway) Invoke(ctx context.Context, c Call, emit func(Chunk) error) (Result, error) {
	pr, err := tenancy.From(ctx)
	if err != nil {
		return Result{}, errors.Join(ErrForbidden, err)
	}
	if err := g.authorize(ctx, pr); err != nil {
		return Result{}, err
	}
	if b, ok := g.Failover.Halt.(Binder); ok { // a halt cancels this call at once (M4)
		var stop context.CancelFunc
		ctx, stop = b.BindRun(ctx)
		defer stop()
	}
	if err := g.Failover.halted(ctx); err != nil {
		return Result{}, err
	}
	p, err := g.prepare(ctx, c)
	if err != nil {
		return Result{}, err
	}
	entry, cacheable := g.cacheEntry(ctx, pr, p)
	if cacheable {
		if res, ok, err := g.lookup(ctx, entry, p, emit); ok || err != nil {
			return res, err
		}
	}
	if g.Governor != nil {
		if err := g.Governor.Check(ctx, suryav1.TelemetryKind_TELEMETRY_KIND_LLM_CALL, c.Agent, "", "", nil); err != nil {
			return Result{}, errors.Join(ErrThrottled, err)
		}
	}
	headroom, err := g.Budget.Headroom(ctx)
	if err != nil {
		return Result{}, budgetErr(err)
	}
	d, err := g.Router.Route(router.Input{
		Text: p.text, Turns: len(p.msgs), EstInTokens: p.estimate(), MaxTokens: int64(p.maxTokens),
		Tainted: p.tainted, Quarantined: c.Quarantined, SLAms: g.SLAms, Headroom: headroom, Pinned: p.model,
		ForcedTool: forcesTool(p.choice),
	})
	if errors.Is(err, router.ErrForcedTool) {
		return Result{}, errors.Join(ErrForcedTool, err)
	}
	if errors.Is(err, router.ErrBudget) {
		return Result{}, errors.Join(ErrBudgetExhausted, err)
	}
	if err != nil {
		return Result{}, errors.Join(ErrNoCandidate, err)
	}
	// Free models (price 0, usually local) have nothing to hold. Headroom above has already
	// refused an environment without a budget.
	var resv budget.Reservation
	if d.Reserve > 0 {
		if resv, err = g.Budget.Reserve(ctx, d.Reserve); err != nil {
			return Result{}, budgetErr(err)
		}
	}
	trust := suryav1.TrustLevel_TRUST_LEVEL_AUTHENTICATED_USER
	if p.tainted {
		trust = suryav1.TrustLevel_TRUST_LEVEL_TOOL_OUTPUT
	}
	// Invariant 7: the governed action happens only after this append succeeds.
	if err := g.Audit.Record(ctx, audit.Event{Type: "llm.invoke", Payload: map[string]any{
		"request_digest": p.digest, "requested_model": p.model, "routed_model": d.Candidates[0].Name,
		"tier": d.Tier.String(), "input_trust": trust.String(), "reserved_micro_usd": d.Reserve,
		"complexity": d.Complexity, "stream": emit != nil, "agent": c.Agent, "prompt_sha256": p.promptSHA,
		"tools": toolNames(p.tools),
	}}); err != nil {
		g.settle(ctx, resv, 0)
		return Result{}, errors.Join(ErrUnavailable, err)
	}
	return g.call(ctx, p, d, resv, entry, cacheable, emit)
}

func (g *Gateway) call(ctx context.Context, p prepared, d router.Decision, resv budget.Reservation,
	entry cache.Entry, cacheable bool, emit func(Chunk) error,
) (Result, error) {
	req := Request{System: p.systemPrompt(), Messages: p.msgs, MaxTokens: p.maxTokens, Tools: p.tools, ToolChoice: p.choice}
	cands := make([]Candidate, 0, len(d.Candidates))
	for _, m := range d.Candidates {
		e := g.Models[m.Name]
		cands = append(cands, Candidate{Name: m.Name, Upstream: e.Upstream, Provider: e.Provider})
	}
	started := false
	wrapped := emit
	if emit != nil {
		wrapped = func(ch Chunk) error { started = true; return emit(ch) }
	}
	resp, out, callErr := g.Failover.Do(ctx, cands, req, wrapped)
	actual := int64(0)
	if m, ok := g.Models[out.Served]; ok && (callErr == nil || started) {
		actual = router.Cost(m.Model, resp.Usage.InputTokens, resp.Usage.OutputTokens)
		if resp.Usage == (Usage{}) {
			actual = resv.Amount // usage unknown: charge the worst case
		}
	}
	g.settle(ctx, resv, actual)
	bg := context.WithoutCancel(ctx)
	if g.Governor != nil {
		g.Governor.Spent(bg, actual)
	}
	if callErr != nil && ctx.Err() != nil && !errors.Is(callErr, ErrHalted) {
		if herr := g.Failover.halted(bg); herr != nil {
			callErr = errors.Join(herr, callErr) // cancelled by the kill switch, not the caller
		}
	}
	finish := resp.FinishReason
	if errors.Is(callErr, ErrHalted) {
		finish = "halted"
	} else if callErr != nil {
		finish = "error"
	}
	if err := g.Audit.Record(bg, audit.Event{Type: "llm.complete", Payload: map[string]any{
		"request_digest": p.digest, "served_model": out.Served, "input_tokens": resp.Usage.InputTokens,
		"output_tokens": resp.Usage.OutputTokens, "cost_micro_usd": actual, "finish_reason": finish,
		"cache_hit": false, "failovers": out.Failovers, "tool_calls": len(resp.ToolCalls),
	}}); err != nil {
		g.log().Error("llm.complete audit failed", "digest", p.digest, "err", err.Error())
	}
	res := Result{Response: resp, Served: out.Served, Failovers: out.Failovers, Tainted: p.tainted, PromptSHA256: p.promptSHA}
	if callErr != nil {
		return res, callErr
	}
	if cacheable && resp.FinishReason == FinishStop {
		if raw, err := json.Marshal(resp); err == nil {
			if err := g.Cache.Put(bg, entry, raw); err != nil {
				g.log().Warn("cache store failed", "err", err.Error())
			}
		}
	}
	return res, nil
}

func (g *Gateway) settle(ctx context.Context, r budget.Reservation, actual int64) {
	if r == (budget.Reservation{}) {
		return // free: nothing was held
	}
	if err := g.Budget.Settle(context.WithoutCancel(ctx), r, actual); err != nil {
		g.log().Error("budget settle failed", "reservation", r.ID, "err", err.Error())
	}
}

func budgetErr(err error) error {
	if errors.Is(err, budget.ErrExhausted) || errors.Is(err, budget.ErrNoBudget) {
		return errors.Join(ErrBudgetExhausted, err)
	}
	return errors.Join(ErrUnavailable, err)
}

// systemPrompt is the trusted instruction sent with the call: the verified agent prompt, and
// the spotlighting preamble when the input is tainted.
func (p prepared) systemPrompt() string {
	if p.tainted {
		return strings.TrimSpace(p.system + "\n\n" + untrustedPreamble)
	}
	return p.system
}

// estimateTokens is the input-token estimate behind routing and the budget reservation. It
// covers everything sent, the system prompt included, at 3 bytes per token: above the real
// count for ordinary text, so reservations err on the safe side.
func estimateTokens(s string) int64 { return int64(len(s)/3 + 1) }

// estimate covers the whole request, tool call signatures included.
func (p prepared) estimate() int64 {
	n := estimateTokens(p.systemPrompt() + p.text)
	for _, m := range p.msgs {
		for _, c := range m.ToolCalls {
			n += int64(len(c.Signature) / 3)
		}
	}
	return n
}

// toolNames lists the offered tools for the audit record (definitions are in the digest).
func toolNames(defs []ToolDef) []string {
	out := make([]string, 0, len(defs))
	for _, d := range defs {
		out = append(out, d.Name)
	}
	return out
}
