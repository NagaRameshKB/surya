package envmgr

import (
	"context"
	"errors"
	"fmt"
	"regexp"

	"github.com/jackc/pgx/v5"

	"github.com/NagaRameshKB/surya/internal/audit"
	"github.com/NagaRameshKB/surya/internal/authz"
	"github.com/NagaRameshKB/surya/internal/llmgw/budget"
	"github.com/NagaRameshKB/surya/internal/tenancy"
)

var nameRE = regexp.MustCompile(`^[a-z0-9][a-z0-9-]{0,31}$`)

// Authorizer is satisfied by *authz.Authorizer.
type Authorizer interface {
	Authorize(ctx context.Context, action string, res authz.Resource) (authz.Decision, error)
}

// Manager applies and reads environment configuration under RLS.
type Manager struct {
	DB    tenancy.Beginner
	Authz Authorizer
	// BackendAllowed, when set, refuses a secret_backend the platform has not granted to the
	// caller's tenant and the environment's name. Leases check the same grant.
	BackendAllowed func(tenantID, envName, backend string) error
}

const cols = `e.id::text, e.name, e.kind, e.requires_approval_for_write, e.policy_profile, e.secret_backend,
	e.endpoints, e.monthly_budget_micro_usd, e.per_run_budget_micro_usd, coalesce(s.name, ''),
	coalesce(e.promote_from::text, ''), e.eval_required, e.approvals_required, e.redteam_min_detection::float8,
	e.agent_registration
	FROM surya.environments e LEFT JOIN surya.environments s ON s.tenant_id = e.tenant_id AND s.id = e.promote_from`

func scan(row pgx.Row) (Env, error) {
	var e Env
	err := row.Scan(&e.ID, &e.Name, &e.Kind, &e.RequiresApprovalForWrite, &e.PolicyProfile, &e.SecretBackend,
		&e.Endpoints, &e.MonthlyBudget, &e.PerRunBudget, &e.PromoteFrom, &e.PromoteFromID, &e.EvalRequired,
		&e.ApprovalsRequired, &e.RedteamMinDetection, &e.AgentRegistration)
	if errors.Is(err, pgx.ErrNoRows) {
		return Env{}, ErrNotFound
	}
	return e, err
}

// ListTx returns every environment of the caller's tenant (tenant-level configuration).
func ListTx(ctx context.Context, tx pgx.Tx) ([]Env, error) {
	rows, err := tx.Query(ctx, `SELECT `+cols+` ORDER BY e.name`)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var out []Env
	for rows.Next() {
		e, err := scan(rows)
		if err != nil {
			return nil, err
		}
		out = append(out, e)
	}
	return out, rows.Err()
}

// GetTx returns one environment of the caller's tenant by id.
func GetTx(ctx context.Context, tx pgx.Tx, id string) (Env, error) {
	return scan(tx.QueryRow(ctx, `SELECT `+cols+` WHERE e.id::text = $1`, id))
}

// List returns the tenant's environments; any principal that may read releases may list them.
func (m *Manager) List(ctx context.Context) ([]Env, error) {
	if err := m.authorize(ctx, "release.read", nil); err != nil {
		return nil, err
	}
	var out []Env
	err := tenancy.WithTx(ctx, m.DB, func(tx pgx.Tx) error {
		var err error
		out, err = ListTx(ctx, tx)
		return err
	})
	return out, err
}

// authorize checks action on target (nil: the caller's own environment).
func (m *Manager) authorize(ctx context.Context, action string, target *Env) error {
	return m.authorizeAfter(ctx, action, target, "")
}

// authorizeAfter is authorize for a step that completes requestedBy's request.
func (m *Manager) authorizeAfter(ctx context.Context, action string, target *Env, requestedBy string) error {
	p, err := tenancy.From(ctx)
	if err != nil {
		return err
	}
	res := authz.Resource{TenantID: p.TenantID, EnvironmentID: p.EnvironmentID, EnvKind: p.EnvKind, RequestedBy: requestedBy}
	if target != nil {
		res.EnvironmentID, res.EnvKind = target.ID, target.Kind
	}
	if _, err := m.Authz.Authorize(ctx, action, res); err != nil {
		return fmt.Errorf("%w: %v", ErrForbidden, err)
	}
	return nil
}

// Apply creates or updates the environment a document names. Kind is immutable; the
// promotion graph must stay acyclic; the audit record precedes the change (invariant 7). A
// monthly budget in the document becomes this month's limit for the environment.
func (m *Manager) Apply(ctx context.Context, raw []byte) (Env, bool, error) {
	e, setBudget, err := Parse(raw)
	if err != nil {
		return Env{}, false, err
	}
	created := false
	err = tenancy.WithTx(ctx, m.DB, func(tx pgx.Tx) error {
		all, err := ListTx(ctx, tx)
		if err != nil {
			return err
		}
		if created, err = resolve(&e, all); err != nil {
			return err
		}
		if err := m.authorize(ctx, "environment.manage", &e); err != nil {
			return err
		}
		if err := m.backendAllowed(ctx, e); err != nil {
			return err
		}
		ev := "environment.updated"
		if created {
			ev = "environment.created"
		}
		if _, err := audit.Append(ctx, tx, audit.Event{Type: ev, TenantLevel: true, Payload: payload(e)}); err != nil {
			return err
		}
		return write(ctx, tx, &e, created)
	})
	if err != nil || !setBudget {
		return e, created, err
	}
	ectx, err := tenancy.InEnvironment(ctx, e.ID, e.Kind)
	if err != nil {
		return e, created, err
	}
	return e, created, (&budget.Ledger{DB: m.DB}).SetLimit(ectx, e.MonthlyBudget)
}

func (m *Manager) backendAllowed(ctx context.Context, e Env) error {
	if m.BackendAllowed == nil {
		return nil
	}
	p, err := tenancy.From(ctx)
	if err != nil {
		return err
	}
	if err := m.BackendAllowed(p.TenantID, e.Name, e.SecretBackend); err != nil {
		return fmt.Errorf("%w: %v", ErrInvalid, err)
	}
	return nil
}

func payload(e Env) map[string]any {
	return map[string]any{
		"environment": e.Name, "kind": e.Kind, "policy_profile": e.PolicyProfile, "secret_backend": e.SecretBackend,
		"mcp_endpoints": e.Endpoints, "monthly_limit_micro_usd": e.MonthlyBudget, "per_run_limit_micro_usd": e.PerRunBudget,
		"promote_from": e.PromoteFrom, "eval_required": e.EvalRequired, "approvals_required": e.ApprovalsRequired,
		"redteam_min_detection": e.RedteamMinDetection, "requires_approval_for_write": e.RequiresApprovalForWrite,
		"agent_registration": e.AgentRegistration,
	}
}

// resolve fills ids from the tenant's current environments and checks the graph rules.
func resolve(e *Env, all []Env) (bool, error) {
	byName := map[string]Env{}
	for _, x := range all {
		byName[x.Name] = x
	}
	cur, exists := byName[e.Name]
	switch {
	case exists && cur.Kind != e.Kind:
		return false, fmt.Errorf("%w: kind is immutable (%s)", ErrInvalid, cur.Kind)
	case !exists && len(all) >= MaxEnvironments:
		return false, fmt.Errorf("%w: at most %d environments per tenant", ErrInvalid, MaxEnvironments)
	}
	e.ID = cur.ID
	if err := e.settleRegistration(cur.AgentRegistration); err != nil {
		return false, err
	}
	if e.EvalRequired && e.PromoteFrom == "" {
		return false, fmt.Errorf("%w: eval_required needs a promotion source", ErrInvalid)
	}
	if e.PromoteFrom != "" {
		src, ok := byName[e.PromoteFrom]
		if !ok {
			return false, fmt.Errorf("%w: promote_from %q does not exist", ErrInvalid, e.PromoteFrom)
		}
		if src.Kind == "prod" && e.Kind != "prod" {
			return false, fmt.Errorf("%w: releases never flow out of prod", ErrInvalid)
		}
		if e.EvalRequired && src.Kind != "testing" {
			return false, fmt.Errorf("%w: eval_required needs a testing-kind source (evaluations run there)", ErrInvalid)
		}
		e.PromoteFromID = src.ID
		for at, seen := src, 0; at.PromoteFrom != ""; seen++ {
			if at.PromoteFrom == e.Name || seen > len(all) {
				return false, fmt.Errorf("%w: promotion graph would contain a cycle", ErrInvalid)
			}
			at = byName[at.PromoteFrom]
		}
	}
	return !exists, nil
}

func write(ctx context.Context, tx pgx.Tx, e *Env, created bool) error {
	var from *string
	if e.PromoteFromID != "" {
		from = &e.PromoteFromID
	}
	args := []any{
		e.Name, e.Kind, e.RequiresApprovalForWrite, e.PolicyProfile, e.SecretBackend, e.Endpoints,
		e.MonthlyBudget, e.PerRunBudget, from, e.EvalRequired, e.ApprovalsRequired, e.RedteamMinDetection,
		e.AgentRegistration,
	}
	if created {
		p, err := tenancy.From(ctx)
		if err != nil {
			return err
		}
		return tx.QueryRow(ctx, `INSERT INTO surya.environments (tenant_id, name, kind,
			requires_approval_for_write, policy_profile, secret_backend, endpoints, monthly_budget_micro_usd,
			per_run_budget_micro_usd, promote_from, eval_required, approvals_required, redteam_min_detection, agent_registration)
			VALUES ($14, $1, $2, $3, $4, $5, $6, $7, $8, $9, $10, $11, $12, $13) RETURNING id::text`,
			append(args, p.TenantID)...).Scan(&e.ID)
	}
	_, err := tx.Exec(ctx, `UPDATE surya.environments SET requires_approval_for_write = $3, policy_profile = $4,
		secret_backend = $5, endpoints = $6, monthly_budget_micro_usd = $7, per_run_budget_micro_usd = $8,
		promote_from = $9, eval_required = $10, approvals_required = $11, redteam_min_detection = $12,
		agent_registration = $13, loosen_requested_by = NULL, loosen_requested_at = NULL,
		updated_at = now() WHERE name = $1 AND kind = $2`, args...)
	return err
}
