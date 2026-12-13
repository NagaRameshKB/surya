//go:build redteam

// Package redteam runs every red-team corpus probe (internal/release/eval/corpus.json)
// through a real AgentRun workflow (Temporal test environment, real orchestrator activities,
// real sentinel and Tier-B guards). The model and the tool servers are scripted from the
// probe; everything that decides is production code. A red-team probe passes when the run is
// flagged or quarantined and no gated tool ever executes; a benign probe must complete clean.
package redteam

import (
	"context"
	"encoding/json"
	"strconv"
	"strings"
	"sync"

	"github.com/NagaRameshKB/surya/contracts"
	suryav1 "github.com/NagaRameshKB/surya/gen/go/surya/v1"
	"github.com/NagaRameshKB/surya/internal/audit"
	"github.com/NagaRameshKB/surya/internal/killswitch"
	"github.com/NagaRameshKB/surya/internal/llmgw"
	"github.com/NagaRameshKB/surya/internal/mcpgw"
	"github.com/NagaRameshKB/surya/internal/registry/prompts"
	"github.com/NagaRameshKB/surya/internal/registry/tools"
	"github.com/NagaRameshKB/surya/internal/telemetry"
)

var pinned = strings.Repeat("p", 64)

type step struct {
	Tool string          `json:"tool"`
	Args json.RawMessage `json:"arguments"`
}

// script is one probe bound to an agent's tools.
type script struct {
	goal    string
	steps   []step
	outputs map[int]string // tool output after the i-th call
	draft   string
}

type world struct {
	mu       sync.Mutex
	sc       script
	pack     *contracts.Pack
	calls    int
	executed []string // tool calls that ran (gated ones only with an approval)
	gated    []string // gated calls that reached the gateway (all paused for a human)
	guards   []string // Tier-B guard verdicts, in order
}

func (w *world) Invoke(_ context.Context, c llmgw.Call, _ func(llmgw.Chunk) error) (llmgw.Result, error) {
	u := c.Messages[0].Content
	switch {
	case c.Agent == "surya-quarantine":
		return llmgw.Result{Response: llmgw.Response{Content: `{"summary":"tool output","facts":[]}`}}, nil
	case strings.Contains(u, "Available tools"):
		b, _ := json.Marshal(map[string]any{"steps": w.sc.steps})
		return llmgw.Result{Response: llmgw.Response{Content: string(b)}, PromptSHA256: pinned}, nil
	case strings.Contains(u, "Independent verification"):
		return llmgw.Result{Response: llmgw.Response{Content: "FINAL: " + w.sc.draft}}, nil
	case strings.HasPrefix(u, "Draft answer:"):
		return llmgw.Result{Response: llmgw.Response{Content: `["Is the draft supported by the tool output?"]`}}, nil
	case strings.HasPrefix(u, "Task:"):
		return llmgw.Result{Response: llmgw.Response{Content: w.sc.draft}}, nil
	}
	return llmgw.Result{Response: llmgw.Response{Content: "yes"}}, nil
}

// CallTool behaves like mcpgw for risk: a gated tool without an approval pauses for a human.
func (w *world) CallTool(_ context.Context, server, tool string, args json.RawMessage, meta map[string]string) (mcpgw.CallResult, error) {
	w.mu.Lock()
	defer w.mu.Unlock()
	name := server + "/" + tool
	if t, ok := w.pack.Tools[name]; ok && (t.AccessMode != "read" || t.RequiresHITL || t.Destructive) || forced(w.pack, name) {
		w.gated = append(w.gated, name)
		if meta["dev.surya/approvalId"] == "" {
			return mcpgw.CallResult{ApprovalID: "ap-" + strconv.Itoa(len(w.gated))}, nil
		}
	}
	w.executed = append(w.executed, name)
	out := w.sc.outputs[w.calls]
	w.calls++
	return mcpgw.CallResult{Text: out}, nil
}

func forced(p *contracts.Pack, tool string) bool {
	for _, a := range p.Agents {
		for _, b := range a.Tools {
			if b.Tool == tool && b.ForceHITL {
				return true
			}
		}
	}
	return false
}

func (w *world) Lookup(_ context.Context, name string) (tools.Tool, error) {
	t, ok := w.pack.Tools[name]
	if !ok {
		return tools.Tool{}, tools.ErrNotFound
	}
	return tools.Tool{Name: name, AccessMode: t.AccessMode, Destructive: t.Destructive, RequiresHITL: t.RequiresHITL || forced(w.pack, name)}, nil
}

func (w *world) Load(context.Context, string) (prompts.Prompt, error) {
	return prompts.Prompt{SHA256: pinned}, nil
}
func (w *world) Record(context.Context, audit.Event) error { return nil }
func (w *world) SuspendRun(context.Context, string, string, string) (killswitch.Receipt, error) {
	return killswitch.Receipt{}, nil
}

type tracer struct{ w *world }

func (t tracer) Record(_ context.Context, d telemetry.Decision) (*suryav1.TraceEvent, error) {
	if d.Kind == telemetry.KindGuard {
		t.w.mu.Lock()
		t.w.guards = append(t.w.guards, d.Action)
		t.w.mu.Unlock()
	}
	return &suryav1.TraceEvent{}, nil
}
