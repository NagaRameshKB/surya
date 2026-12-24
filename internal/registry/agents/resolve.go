package agents

import (
	"context"
	"errors"
	"strings"
	"sync"
	"time"

	"github.com/jackc/pgx/v5"

	"github.com/NagaRameshKB/surya/contracts"
	"github.com/NagaRameshKB/surya/internal/authz"
	"github.com/NagaRameshKB/surya/internal/tenancy"
)

// ResolveTTL bounds how long a replica trusts a login it has found without reading it again.
const ResolveTTL = 10 * time.Second

// maxResolved bounds the positive cache; when full it is dropped and read again.
const maxResolved = 10000

// Resolver tells the policy which registered agent a caller is (design section 5, rule 1). It
// is the authz.AgentLookup of both gateways.
type Resolver struct {
	Registry *Registry
	// Setting returns an environment's agent_registration setting.
	Setting func(ctx context.Context, tenantID, envID string) (string, error)
	Now     func() time.Time

	mu   sync.Mutex
	seen map[[4]string]resolved // tenant, environment, issuer, subject
}

type resolved struct {
	agent authz.Agent
	until time.Time
}

// Lookup resolves the caller in ctx. A caller without a registered agent is not an error: the
// policy decides, by the environment's setting. Only found agents are cached.
func (r *Resolver) Lookup(ctx context.Context) (authz.Agent, error) {
	p, err := tenancy.From(ctx)
	if err != nil {
		return authz.Agent{}, err
	}
	setting, err := r.Setting(ctx, p.TenantID, p.EnvironmentID)
	if err != nil {
		return authz.Agent{}, err
	}
	key := [4]string{p.TenantID, p.EnvironmentID, p.Issuer, p.Subject}
	a, ok := r.cached(key)
	if !ok {
		if err := tenancy.WithTx(ctx, r.Registry.DB, func(tx pgx.Tx) error {
			var err error
			a, err = r.read(ctx, tx, p)
			return err
		}); err != nil {
			return authz.Agent{}, err
		}
		if a.Name != "" {
			r.remember(key, a)
		}
	}
	a.Registration = setting
	a.Unreviewed = a.Name != "" && p.EnvKind == "prod" && !r.now().Before(a.ReviewedUntil)
	return a, nil
}

// read finds the caller's agent: by name for the orchestrator's own agents, by login for the
// rest. A row that does not verify is Tampered; one that is not in force counts as absent.
func (r *Resolver) read(ctx context.Context, tx pgx.Tx, p tenancy.Principal) (authz.Agent, error) {
	name, external := strings.TrimPrefix(p.Subject, "agent:"), false
	if !p.HasRole(tenancy.RoleAgentRuntime) {
		l, err := r.Registry.scanLogin(p, tx.QueryRow(ctx, `SELECT `+loginCols+` FROM surya.agent_logins l
			WHERE l.issuer = $1 AND l.subject = $2`, p.Issuer, p.Subject))
		switch {
		case errors.Is(err, pgx.ErrNoRows):
			return authz.Agent{}, nil
		case err != nil:
			return authz.Agent{}, err
		case !l.Verified:
			return authz.Agent{Tampered: true}, nil
		case l.Status != LoginActive:
			return authz.Agent{}, nil
		}
		name, external = l.Agent, true
	}
	a, err := r.Registry.scan(p, tx.QueryRow(ctx, selectAgent+` WHERE name = $1`, name))
	switch {
	case errors.Is(err, pgx.ErrNoRows):
		return authz.Agent{}, nil
	case err != nil:
		return authz.Agent{}, err
	case !a.Verified:
		return authz.Agent{Tampered: true}, nil
	case !a.Registered() || a.External() != external:
		return authz.Agent{}, nil
	}
	f := facts(a)
	if p.EnvKind != "prod" {
		return f, nil
	}
	rev, err := r.Registry.ReviewTx(ctx, tx, a.Name, a.BundleDigest)
	if errors.Is(err, ErrNotFound) {
		return f, nil
	}
	f.ReviewedUntil = rev.Expires()
	return f, err
}

// facts is what the policy and the gateways need of a's record.
func facts(a Agent) authz.Agent {
	f := authz.Agent{
		Name: a.Name, External: a.External(), HasPrompt: a.SystemPrompt.Ref != "",
		Tools: []string{}, Functions: append([]string{}, a.LocalTools...), ForceHITL: map[string]bool{},
		Reviewed: map[string]contracts.ReviewedTool{},
	}
	for _, t := range a.Tools {
		f.Tools = append(f.Tools, t.Tool)
		f.Functions = append(f.Functions, strings.Replace(t.Tool, "/", "__", 1))
		if t.ForceHITL {
			f.ForceHITL[t.Tool] = true
		}
		if t.Reviewed != nil {
			f.Reviewed[t.Tool] = *t.Reviewed
		}
	}
	if a.Artifact != nil {
		f.Version = a.Artifact.Version
	}
	if a.Budget != nil {
		f.MonthMicroUSD, f.RunMicroUSD = a.Budget.MonthlyLimitMicroUSD, a.Budget.PerRunLimitMicroUSD
	}
	if a.Limits != nil {
		f.MaxRun, f.MaxToolCalls = time.Duration(a.Limits.MaxRunMinutes)*time.Minute, a.Limits.MaxToolCalls
	}
	return f
}

// BuiltIn resolves the agent name that SURYA runs itself, for a caller about to start it.
func (r *Resolver) BuiltIn(ctx context.Context, name string) (authz.Agent, error) {
	p, err := tenancy.From(ctx)
	if err != nil {
		return authz.Agent{}, err
	}
	p.Issuer, p.Subject, p.Roles = "surya://orchestrator", "agent:"+name, []string{tenancy.RoleAgentRuntime}
	return r.Lookup(tenancy.WithPrincipal(ctx, p))
}

func (r *Resolver) now() time.Time {
	if r.Now != nil {
		return r.Now()
	}
	return time.Now()
}

func (r *Resolver) cached(key [4]string) (authz.Agent, bool) {
	r.mu.Lock()
	defer r.mu.Unlock()
	c, ok := r.seen[key]
	if ok && !r.now().Before(c.until) {
		delete(r.seen, key)
		return authz.Agent{}, false
	}
	return c.agent, ok
}

func (r *Resolver) remember(key [4]string, a authz.Agent) {
	r.mu.Lock()
	defer r.mu.Unlock()
	if r.seen == nil || len(r.seen) >= maxResolved {
		r.seen = map[[4]string]resolved{}
	}
	r.seen[key] = resolved{a, r.now().Add(ResolveTTL)}
}
