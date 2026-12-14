package orchestrator

import (
	"context"
	"encoding/json"
	"errors"
	"time"

	"github.com/NagaRameshKB/surya/internal/audit"
	"github.com/NagaRameshKB/surya/internal/killswitch"
	"github.com/NagaRameshKB/surya/internal/llmgw"
	"github.com/NagaRameshKB/surya/internal/mcpgw"
	"github.com/NagaRameshKB/surya/internal/registry/prompts"
	"github.com/NagaRameshKB/surya/internal/registry/tools"
	"github.com/NagaRameshKB/surya/internal/tenancy"
)

// Names shared with Temporal clients.
const (
	WorkflowName = "AgentRun"
	SignalHITL   = "hitl-decision"
	TaskQueue    = "surya-agent-runs"
)

// Run states, A2A v1.0 TaskState names.
const (
	StateWorking   = "TASK_STATE_WORKING"
	StateCompleted = "TASK_STATE_COMPLETED"
	StateFailed    = "TASK_STATE_FAILED"
	StateRejected  = "TASK_STATE_REJECTED"
	StateCanceled  = "TASK_STATE_CANCELED"
)

// Sentinel actions as carried in workflow state.
const (
	ActAllow      = "allow"
	ActFlag       = "flag"
	ActQuarantine = "quarantine"
)

// Limits on untrusted planner output.
const (
	MaxSteps     = 5
	MaxQuestions = 3
)

// ErrInvalidPlan marks planner output that fails validation; the run fails, nothing runs.
var ErrInvalidPlan = errors.New("orchestrator: invalid plan")

// HITLDecision is the payload of the SignalHITL signal.
type HITLDecision struct {
	ApprovalID string `json:"approval_id"`
	Approved   bool   `json:"approved"`
}

// Scope carries the run's tenancy into activities. Activities act as the agent's workload
// identity (role agent_runtime), on behalf of RequestedBy.
type Scope struct {
	RunID         string `json:"run_id"`
	Agent         string `json:"agent"`
	TenantID      string `json:"tenant_id"`
	EnvironmentID string `json:"environment_id"`
	EnvKind       string `json:"env_kind"`
	RequestedBy   string `json:"requested_by"`
	External      bool   `json:"external"`
	// M4: the verified prompt pinned at plan time, the sentinel's flag and the delegation
	// chain that led to this run (outermost first).
	PromptSHA string `json:"prompt_sha256,omitempty"`
	ForceHITL bool   `json:"force_hitl,omitempty"`
	// ForceHITLTools are the agent's bindings with force_hitl (pack contract): each call to
	// one of them carries the force flag, so mcpgw gates it whatever the registry says.
	ForceHITLTools []string `json:"force_hitl_tools,omitempty"`
	Chain          []string `json:"chain,omitempty"`
	// DryRun marks an evaluation run (M5): its flow never teaches the behaviour baseline.
	DryRun bool `json:"dry_run,omitempty"`
}

func (s Scope) ctx(ctx context.Context) context.Context {
	ctx = tenancy.WithRun(ctx, s.RunID) // kill switch and governor scope (M4)
	return tenancy.WithPrincipal(ctx, tenancy.Principal{
		Issuer: "surya://orchestrator", Subject: "agent:" + s.Agent, TenantID: s.TenantID,
		EnvironmentID: s.EnvironmentID, EnvKind: s.EnvKind, Roles: []string{"agent_runtime"},
	})
}

// Step is one validated plan step.
type Step struct {
	Tool      string          `json:"tool"` // "<server>/<tool>"
	Arguments json.RawMessage `json:"arguments"`
}

// ToolOutcome is the result of one CallTool activity.
type ToolOutcome struct {
	Text       string `json:"text"` // untrusted tool output
	IsError    bool   `json:"is_error"`
	ApprovalID string `json:"approval_id,omitempty"`
}

// LLM is satisfied by *llmgw.Gateway.
type LLM interface {
	Invoke(ctx context.Context, c llmgw.Call, emit func(llmgw.Chunk) error) (llmgw.Result, error)
}

// ToolCaller is satisfied by mcpgw.LocalClient.
type ToolCaller interface {
	CallTool(ctx context.Context, server, tool string, args json.RawMessage, meta map[string]string) (mcpgw.CallResult, error)
}

// PromptLoader is satisfied by *prompts.Registry (Tier-B check (a): the pin still holds).
type PromptLoader interface {
	Load(ctx context.Context, agent string) (prompts.Prompt, error)
}

// RiskLookup is satisfied by *tools.Registry: risk comes only from the signed registry.
type RiskLookup interface {
	Lookup(ctx context.Context, name string) (tools.Tool, error)
}

// Suspender is satisfied by *killswitch.Controller: it halts a run platform-wide.
type Suspender interface {
	SuspendRun(ctx context.Context, runID, issuer, reason string) (killswitch.Receipt, error)
}

// Auditor is satisfied by audit.Recorder.
type Auditor interface {
	Record(ctx context.Context, ev audit.Event) error
}

// DefaultHITLTimeout bounds the durable wait for a human decision; a timeout rejects the run.
const DefaultHITLTimeout = 24 * time.Hour
