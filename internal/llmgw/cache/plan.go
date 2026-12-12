package cache

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"time"

	"github.com/jackc/pgx/v5"

	"github.com/NagaRameshKB/surya/contracts"
	"github.com/NagaRameshKB/surya/internal/tenancy"
)

// PlanStep is one tool invocation in a cached action plan.
type PlanStep struct {
	Tool string          `json:"tool"`
	Args json.RawMessage `json:"args,omitempty"`
}

// RiskLookup resolves a tool's authoritative risk from the signed tool registry; it is never
// taken from the plan, the model or an MCP server's self-description.
type RiskLookup func(tool string) (contracts.ToolSpec, bool)

// PackRisk serves RiskLookup from a loaded domain pack.
func PackRisk(p *contracts.Pack) RiskLookup {
	return func(tool string) (contracts.ToolSpec, bool) {
		t, ok := p.Tools[tool]
		return t, ok
	}
}

// ErrNotCacheable is returned for plans containing anything but known read-only tools.
var ErrNotCacheable = errors.New("cache: plan is not read-only")

// Plans caches deterministic read-only action plans.
type Plans struct {
	Store *Store
	Risk  RiskLookup
}

func (p Plans) check(steps []PlanStep) error {
	if p.Risk == nil || len(steps) == 0 {
		return ErrNotCacheable
	}
	for _, s := range steps {
		t, ok := p.Risk(s.Tool)
		if !ok {
			return fmt.Errorf("%w: unknown tool %q", ErrNotCacheable, s.Tool)
		}
		if t.AccessMode != "read" || t.Destructive || t.RequiresHITL {
			return fmt.Errorf("%w: %q is %s", ErrNotCacheable, s.Tool, t.AccessMode)
		}
	}
	return nil
}

// Put stores steps for goal. Any write, destructive, HITL-gated or unknown tool rejects the
// whole plan (invariant 3: never cache write).
func (p Plans) Put(ctx context.Context, partition Digest, goal []byte, steps []PlanStep) error {
	if err := p.check(steps); err != nil {
		return err
	}
	raw, err := json.Marshal(steps)
	if err != nil {
		return err
	}
	key := Derive(partition, "plan", goal)
	ttl := p.Store.TTL
	if ttl <= 0 || ttl > 7*24*time.Hour {
		ttl = 24 * time.Hour
	}
	return tenancy.WithTx(ctx, p.Store.DB, func(tx pgx.Tx) error {
		dk, err := p.Store.KEK.dek(ctx, tx, true)
		if err != nil {
			return err
		}
		nonce, ct, err := seal(dk.key, raw, aad(partition, key))
		if err != nil {
			return err
		}
		pr, _ := tenancy.From(ctx)
		_, err = tx.Exec(ctx, `INSERT INTO surya.llm_plan_cache
				(tenant_id, environment_id, plan_key, key_id, nonce, ciphertext, expires_at)
			VALUES ($1, $2, $3, $4, $5, $6, now() + make_interval(secs => $7))
			ON CONFLICT (tenant_id, environment_id, plan_key) DO UPDATE SET key_id = EXCLUDED.key_id,
				nonce = EXCLUDED.nonce, ciphertext = EXCLUDED.ciphertext, created_at = now(),
				expires_at = EXCLUDED.expires_at`,
			pr.TenantID, pr.EnvironmentID, key[:], dk.id, nonce, ct, ttl.Seconds())
		return err
	})
}

// Get returns the cached plan for goal. Steps are re-checked against the registry on every
// read, so a tool reclassified as write after caching invalidates the plan.
func (p Plans) Get(ctx context.Context, partition Digest, goal []byte) ([]PlanStep, error) {
	key := Derive(partition, "plan", goal)
	var steps []PlanStep
	err := tenancy.WithTx(ctx, p.Store.DB, func(tx pgx.Tx) error {
		dk, err := p.Store.KEK.dek(ctx, tx, false)
		if errors.Is(err, pgx.ErrNoRows) {
			return ErrMiss
		}
		if err != nil {
			return err
		}
		var keyID string
		var nonce, ct []byte
		err = tx.QueryRow(ctx, `SELECT key_id::text, nonce, ciphertext FROM surya.llm_plan_cache
			WHERE plan_key = $1 AND expires_at > now()`, key[:]).Scan(&keyID, &nonce, &ct)
		if errors.Is(err, pgx.ErrNoRows) || (err == nil && keyID != dk.id) {
			return ErrMiss
		}
		if err != nil {
			return err
		}
		raw, err := open(dk.key, nonce, ct, aad(partition, key))
		if err != nil {
			return ErrMiss
		}
		return json.Unmarshal(raw, &steps)
	})
	if err != nil {
		return nil, err
	}
	if err := p.check(steps); err != nil {
		return nil, err
	}
	return steps, nil
}
