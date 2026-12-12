package authz

import (
	"context"
	"errors"
	"fmt"
	"sort"

	"github.com/open-policy-agent/opa/v1/rego"

	"github.com/NagaRameshKB/surya/internal/tenancy"
	"github.com/NagaRameshKB/surya/policy"
)

// Resource is the target of an action; every field is set by the server from stored state,
// never copied from the request body.
type Resource struct {
	TenantID                 string `json:"tenant_id"`
	EnvironmentID            string `json:"environment_id"`
	EnvKind                  string `json:"env_kind"`
	RequiresHITL             bool   `json:"requires_hitl,omitempty"`
	Destructive              bool   `json:"destructive,omitempty"`
	RequiresApprovalForWrite bool   `json:"requires_approval_for_write,omitempty"`
	RequestedBy              string `json:"requested_by,omitempty"`
	HITLApproved             bool   `json:"hitl_approved,omitempty"` // a consumed human approval backs this write
}

// Decision is the policy outcome.
type Decision struct {
	Allow        bool
	RequiresHITL bool
	Reasons      []string
}

// ErrDenied is returned by Authorize for any non-allow decision.
var ErrDenied = errors.New("authz: denied")

// Authorizer holds the prepared policy query; it is safe for concurrent use.
type Authorizer struct {
	q rego.PreparedEvalQuery
}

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
	input := map[string]any{
		"principal": map[string]any{
			"subject": p.Subject, "tenant_id": p.TenantID, "environment_id": p.EnvironmentID,
			"env_kind": p.EnvKind, "roles": roles, "acr": p.ACR,
		},
		"action":   action,
		"resource": res,
	}
	rs, err := a.q.Eval(ctx, rego.EvalInput(input))
	if err != nil {
		return Decision{Reasons: []string{"policy error"}}, fmt.Errorf("authz: eval: %w", err)
	}
	return parse(rs)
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
