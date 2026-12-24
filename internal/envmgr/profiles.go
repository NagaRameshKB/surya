package envmgr

import (
	"context"
	"errors"
	"fmt"
	"sync"
	"time"

	"github.com/jackc/pgx/v5"

	"github.com/NagaRameshKB/surya/internal/authz"
	"github.com/NagaRameshKB/surya/internal/tenancy"
)

// ProfileTTL bounds how long a changed policy profile can take to apply.
const ProfileTTL = 10 * time.Second

// Settings are the per-environment runtime settings other modules enforce (Rule 26).
type Settings struct {
	Name          string // environment name (unique per tenant)
	Kind          string // dev, testing, custom or prod (immutable)
	Profile       string
	SecretBackend string
	PerRunBudget  int64    // micro-USD; 0 = no per-run cap
	Registration  string   // report | required (agent registration)
	Endpoints     []string // mcp_endpoints: the tool servers the environment may reach
}

// Profiles reads environment settings in the caller's tenancy scope (environments are
// tenant-level rows, so another tenant's environment is simply not found) and caches them
// per (tenant, environment) for ProfileTTL. It never caches a failure.
type Profiles struct {
	DB  tenancy.Beginner
	TTL time.Duration
	Now func() time.Time

	mu    sync.Mutex
	cache map[[2]string]cached
}

type cached struct {
	s   Settings
	exp time.Time
}

// Profile is an authz.ProfileLookup: a missing environment is authz.ErrUnknownEnvironment.
func (p *Profiles) Profile(ctx context.Context, tenantID, envID string) (string, error) {
	s, err := p.Settings(ctx, tenantID, envID)
	if errors.Is(err, ErrNotFound) {
		return "", fmt.Errorf("%w: %w", authz.ErrUnknownEnvironment, err)
	}
	return s.Profile, err
}

// Kind is an authz.KindLookup: the environment's stored kind.
func (p *Profiles) Kind(ctx context.Context, tenantID, envID string) (string, error) {
	s, err := p.Settings(ctx, tenantID, envID)
	if errors.Is(err, ErrNotFound) {
		return "", fmt.Errorf("%w: %w", authz.ErrUnknownEnvironment, err)
	}
	return s.Kind, err
}

// Registration returns the environment's agent_registration setting.
func (p *Profiles) Registration(ctx context.Context, tenantID, envID string) (string, error) {
	s, err := p.Settings(ctx, tenantID, envID)
	return s.Registration, err
}

// AllowsServer reports whether the caller's environment allows the tool server URL. A removed
// URL stops being allowed within ProfileTTL.
func (p *Profiles) AllowsServer(ctx context.Context, server string) (bool, error) {
	pr, err := tenancy.From(ctx)
	if err != nil {
		return false, err
	}
	s, err := p.Settings(ctx, pr.TenantID, pr.EnvironmentID)
	return err == nil && allows(s.Endpoints, server), err
}

// Settings returns environment envID's settings; tenantID must be the caller's tenant.
func (p *Profiles) Settings(ctx context.Context, tenantID, envID string) (Settings, error) {
	pr, err := tenancy.From(ctx)
	if err != nil {
		return Settings{}, err
	}
	if pr.TenantID != tenantID {
		return Settings{}, fmt.Errorf("%w: environment of another tenant", ErrNotFound)
	}
	key, now := [2]string{tenantID, envID}, p.now()
	p.mu.Lock()
	if c, ok := p.cache[key]; ok && now.Before(c.exp) {
		p.mu.Unlock()
		return c.s, nil
	}
	p.mu.Unlock()
	var s Settings
	err = tenancy.WithTx(ctx, p.DB, func(tx pgx.Tx) error {
		return tx.QueryRow(ctx, `SELECT name, kind, policy_profile, secret_backend, per_run_budget_micro_usd,
			agent_registration, endpoints
			FROM surya.environments WHERE id::text = $1`, envID).Scan(&s.Name, &s.Kind, &s.Profile,
			&s.SecretBackend, &s.PerRunBudget, &s.Registration, &s.Endpoints)
	})
	if errors.Is(err, pgx.ErrNoRows) {
		return Settings{}, ErrNotFound
	} else if err != nil {
		return Settings{}, err
	}
	ttl := p.TTL
	if ttl == 0 {
		ttl = ProfileTTL
	}
	p.mu.Lock()
	if p.cache == nil {
		p.cache = map[[2]string]cached{}
	}
	p.cache[key] = cached{s, now.Add(ttl)}
	p.mu.Unlock()
	return s, nil
}

func (p *Profiles) now() time.Time {
	if p.Now != nil {
		return p.Now()
	}
	return time.Now()
}
