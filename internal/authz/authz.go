package authz

import (
	"context"
	"errors"
	"fmt"
	"sort"
	"time"

	"github.com/open-policy-agent/opa/v1/rego"

	"github.com/NagaRameshKB/surya/contracts"
	"github.com/NagaRameshKB/surya/internal/tenancy"
	"github.com/NagaRameshKB/surya/policy"
)

// Resource is the target of an action; every field is set by the server from stored state,
// never copied from the request body.
type Resource struct {
	TenantID                 string   `json:"tenant_id"`
	EnvironmentID            string   `json:"environment_id"`
	EnvKind                  string   `json:"env_kind"`
	RequiresHITL             bool     `json:"requires_hitl,omitempty"`
	Destructive              bool     `json:"destructive,omitempty"`
	RequiresApprovalForWrite bool     `json:"requires_approval_for_write,omitempty"`
	RequestedBy              string   `json:"requested_by,omitempty"`
	LaunchedBy               string   `json:"launched_by,omitempty"`   // the person who launched the run (hitl.decide)
	Operators                []string `json:"operators,omitempty"`     // of the agent's record (hitl.decide)
	HITLApproved             bool     `json:"hitl_approved,omitempty"` // a consumed human approval backs this write
	Agent                    string   `json:"agent,omitempty"`         // the agent name the caller claims (from the request)
	// What a registered agent's call is about; the policy holds it against the agent's record.
	Tool      string   `json:"tool,omitempty"`      // full registry name
	Listing   bool     `json:"listing,omitempty"`   // tools/list: the gateway filters the answer by the record
	Functions []string `json:"functions,omitempty"` // tool definitions offered to a model
	RunID     string   `json:"run_id,omitempty"`    // a run already confirmed as the caller's
	Version   string   `json:"version,omitempty"`   // the version an external agent says it runs
}

// Decision is the policy outcome.
type Decision struct {
	Allow        bool
	RequiresHITL bool
	Reasons      []string
	Agent        Agent // the caller's registered agent, for agent actions
}

// ErrUnknownEnvironment is what a ProfileLookup returns for an environment that does not
// exist in the caller's tenant: a plain deny, not an outage.
var ErrUnknownEnvironment = errors.New("authz: unknown environment")

// ErrDenied is returned by Authorize for any non-allow decision.
var ErrDenied = errors.New("authz: denied")

// ProfileLookup returns the policy profile of environment envID of tenantID (Rule 26, M6).
// It runs in the caller's tenancy scope, so another tenant's environment is not found.
type ProfileLookup func(ctx context.Context, tenantID, envID string) (string, error)

// KindLookup returns the stored kind (dev, testing, custom, prod) of environment envID of
// tenantID; like ProfileLookup it runs in the caller's tenancy scope.
type KindLookup func(ctx context.Context, tenantID, envID string) (string, error)

// Agent is what the registry says about the calling login (agent registration, section 5).
type Agent struct {
	Registration string `json:"registration"` // the environment's setting: report | required
	Name         string `json:"name"`         // "" when the login belongs to no registered agent
	Tampered     bool   `json:"tampered"`     // a stored row exists but its signature does not verify
	External     bool   `json:"external"`
	// Unreviewed: prod, and no security review of what the agent runs from is in force.
	Unreviewed bool `json:"unreviewed"`
	// From the reviewed record: registry tools, the function names a model may be offered
	// (those tools as server__tool, and the declared local ones), and the reviewed version.
	Tools     []string        `json:"tools"`
	Functions []string        `json:"functions"`
	Version   string          `json:"version"`
	HasPrompt bool            `json:"-"`
	ForceHITL map[string]bool `json:"-"` // tools that always need a person for this agent
	// Reviewed is how the tools of other packs were reviewed; the MCP gateway refuses a changed one.
	Reviewed map[string]contracts.ReviewedTool `json:"-"`
	// ReviewedUntil is when the agent's security review ends; zero without one. Read in prod only.
	ReviewedUntil time.Time `json:"-"`
	// The record's budget and run limits; the gateways apply them (internal/llmgw/budget, internal/runs).
	MonthMicroUSD int64         `json:"-"`
	RunMicroUSD   int64         `json:"-"`
	MaxRun        time.Duration `json:"-"`
	MaxToolCalls  int           `json:"-"`
}

// Enforced reports whether the environment holds the agent to its record.
func (a Agent) Enforced() bool { return a.Registration == "required" && a.Name != "" }

// AgentLookup resolves the caller in ctx to its registered agent.
type AgentLookup func(ctx context.Context) (Agent, error)

// Authorizer holds the prepared policy query; it is safe for concurrent use.
type Authorizer struct {
	q rego.PreparedEvalQuery
	// Profiles resolves the target environment's policy profile; a lookup error denies.
	// Without it every environment is evaluated under the "default" profile.
	Profiles ProfileLookup
	// Kinds resolves environment kinds from stored state. When set, the
	// resource's env_kind always comes from the database, and a token whose kind claim
	// disagrees with its own environment's stored kind is denied. A lookup error denies.
	Kinds KindLookup
	// Agents resolves the caller's registered agent for agent actions; a lookup error denies.
	// Without it every environment is evaluated as accepting unregistered agents.
	Agents AgentLookup
}

// agentActions are the actions the policy ties to a registered agent (agent_actions in Rego).
var agentActions = map[string]bool{"llm.invoke": true, "tool.call.read": true, "tool.call.write": true, "run.register": true}

// emergency actions never wait on the profile lookup (a database): a halt must work while
// PostgreSQL is down (M4 D1). Profiles cannot relax a halt; they only add requirements.
var emergency = map[string]bool{"run.halt": true, "killswitch.halt_global": true}

// New compiles the embedded policy.
func New(ctx context.Context) (*Authorizer, error) {
	return newWithModule(ctx, policy.AuthzRego)
}

func newWithModule(ctx context.Context, module string) (*Authorizer, error) {
	q, err := rego.New(
		rego.Query("data.surya.authz.decision"),
		rego.Module("authz.rego", module),
		rego.StrictBuiltinErrors(true),
	).PrepareForEval(ctx)
	if err != nil {
		return nil, fmt.Errorf("authz: compile: %w", err)
	}
	return &Authorizer{q: q}, nil
}

// Decide evaluates action on res for the principal in ctx. Errors and undefined results
// yield a deny decision together with the error.
func (a *Authorizer) Decide(ctx context.Context, action string, res Resource) (Decision, error) {
	p, err := tenancy.From(ctx)
	if err != nil {
		return Decision{Reasons: []string{err.Error()}}, err
	}
	roles := p.Roles
	if roles == nil {
		roles = []string{}
	}
	if a.Kinds != nil && !emergency[action] {
		var d *Decision
		if res, d, err = a.storedKinds(ctx, p, res); d != nil {
			return *d, err
		}
	}
	input := map[string]any{
		"principal": map[string]any{
			"subject": p.Subject, "tenant_id": p.TenantID, "environment_id": p.EnvironmentID,
			"env_kind": p.EnvKind, "roles": roles, "acr": p.ACR,
		},
		"action":   action,
		"resource": res,
	}
	if a.Profiles != nil && !emergency[action] {
		env := res.EnvironmentID
		if env == "" {
			env = p.EnvironmentID
		}
		prof, err := a.Profiles(ctx, p.TenantID, env)
		if errors.Is(err, ErrUnknownEnvironment) {
			return Decision{Reasons: []string{"environment not found in tenant"}}, nil
		}
		if err != nil {
			return Decision{Reasons: []string{"policy profile unavailable"}}, fmt.Errorf("authz: profile: %w", err)
		}
		input["env"] = map[string]any{"profile": prof}
	}
	var agent Agent
	if a.Agents != nil && agentActions[action] {
		if agent, err = a.Agents(ctx); err != nil {
			return Decision{Reasons: []string{"agent registry unavailable"}}, fmt.Errorf("authz: agent: %w", err)
		}
		input["agent"] = agent
	}
	rs, err := a.q.Eval(ctx, rego.EvalInput(input))
	if err != nil {
		return Decision{Reasons: []string{"policy error"}}, fmt.Errorf("authz: eval: %w", err)
	}
	d, err := parse(rs)
	d.Agent = agent
	return d, err
}

// storedKinds checks the principal's kind claim against its environment's stored kind and
// replaces res.EnvKind with the target environment's stored kind. A non-nil Decision ends
// Decide (a deny, with an error for lookup failures).
func (a *Authorizer) storedKinds(ctx context.Context, p tenancy.Principal, res Resource) (Resource, *Decision, error) {
	lookup := func(env string) (string, *Decision, error) {
		k, err := a.Kinds(ctx, p.TenantID, env)
		if errors.Is(err, ErrUnknownEnvironment) {
			return "", &Decision{Reasons: []string{"environment not found in tenant"}}, nil
		}
		if err != nil {
			return "", &Decision{Reasons: []string{"environment kind unavailable"}}, fmt.Errorf("authz: kind: %w", err)
		}
		return k, nil, nil
	}
	own, d, err := lookup(p.EnvironmentID)
	if d != nil {
		return res, d, err
	}
	if own != p.EnvKind {
		return res, &Decision{Reasons: []string{"token environment kind does not match the environment"}}, nil
	}
	target := own
	if res.EnvironmentID != "" && res.EnvironmentID != p.EnvironmentID {
		if target, d, err = lookup(res.EnvironmentID); d != nil {
			return res, d, err
		}
	}
	res.EnvKind = target
	return res, nil, nil
}

func parse(rs rego.ResultSet) (Decision, error) {
	if len(rs) != 1 || len(rs[0].Expressions) != 1 {
		return Decision{Reasons: []string{"policy undefined"}}, errors.New("authz: undefined decision")
	}
	m, ok := rs[0].Expressions[0].Value.(map[string]any)
	if !ok {
		return Decision{Reasons: []string{"policy malformed"}}, errors.New("authz: malformed decision")
	}
	allow, okA := m["allow"].(bool)
	hitl, okH := m["requires_hitl"].(bool)
	if !okA || !okH {
		return Decision{Reasons: []string{"policy malformed"}}, errors.New("authz: malformed decision")
	}
	d := Decision{Allow: allow, RequiresHITL: hitl}
	if reasons, ok := m["deny"].([]any); ok {
		for _, r := range reasons {
			if s, ok := r.(string); ok {
				d.Reasons = append(d.Reasons, s)
			}
		}
	}
	sort.Strings(d.Reasons)
	if d.Allow && len(d.Reasons) > 0 {
		return Decision{Reasons: d.Reasons}, errors.New("authz: inconsistent decision")
	}
	return d, nil
}

// Authorize is Decide that returns ErrDenied (wrapping the reasons) unless allowed.
func (a *Authorizer) Authorize(ctx context.Context, action string, res Resource) (Decision, error) {
	d, err := a.Decide(ctx, action, res)
	if err != nil {
		return Decision{}, errors.Join(ErrDenied, err)
	}
	if !d.Allow {
		return d, fmt.Errorf("%w: %v", ErrDenied, d.Reasons)
	}
	return d, nil
}
