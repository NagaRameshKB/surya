//go:build rls

package rls

import (
	"context"
	"strings"
	"testing"

	"github.com/jackc/pgx/v5"
)

var llmTables = []string{"tenant_data_keys", "llm_cache", "llm_plan_cache", "llm_budgets", "llm_reservations"}

// seedLLM writes one row per M2 table for (tenant, env) as the administrator.
func seedLLM(t *testing.T, w *world, tenant, env string) {
	t.Helper()
	ctx := context.Background()
	b32, b12 := strings.Repeat("ab", 32), strings.Repeat("cd", 12)
	stmts := []string{
		`INSERT INTO surya.tenant_data_keys (tenant_id, environment_id, kek_id, wrapped_dek)
		 VALUES ($1, $2, 'env:k', decode(repeat('00', 60), 'hex'))`,
		`INSERT INTO surya.llm_cache (tenant_id, environment_id, entry_key, partition, model_alias,
		 context_digest, key_id, nonce, ciphertext, expires_at) VALUES ($1, $2, decode('` + b32 + `', 'hex'),
		 decode('` + b32 + `', 'hex'), 'auto', decode('` + b32 + `', 'hex'), gen_random_uuid(),
		 decode('` + b12 + `', 'hex'), '\x00', now() + interval '1 hour')`,
		`INSERT INTO surya.llm_plan_cache (tenant_id, environment_id, plan_key, key_id, nonce, ciphertext,
		 expires_at) VALUES ($1, $2, decode('` + b32 + `', 'hex'), gen_random_uuid(), decode('` + b12 + `', 'hex'),
		 '\x00', now() + interval '1 hour')`,
		`INSERT INTO surya.llm_budgets (tenant_id, environment_id, period_start, limit_micro_usd)
		 VALUES ($1, $2, date_trunc('month', now())::date, 100)`,
		`INSERT INTO surya.llm_reservations (tenant_id, environment_id, period_start, amount_micro_usd)
		 VALUES ($1, $2, date_trunc('month', now())::date, 10)`,
	}
	for _, s := range stmts {
		if _, err := w.db.Admin.Exec(ctx, s, tenant, env); err != nil {
			t.Fatalf("seed: %v", err)
		}
	}
}

func TestLLMTablesIsolated(t *testing.T) {
	w := setup(t)
	seedLLM(t, w, w.a, w.envA["testing"])
	scopes := map[string][2]string{
		"owner env": {w.a, w.envA["testing"]}, "same tenant prod": {w.a, w.envA["prod"]},
		"other tenant": {w.b, w.envB["prod"]}, "unset": {"-", ""},
	}
	for name, s := range scopes {
		_ = w.as(t, s[0], s[1], func(tx pgx.Tx) error {
			for _, tbl := range llmTables {
				n := count(t, tx, tbl)
				if want := map[bool]int{true: 1, false: 0}[name == "owner env"]; n != want {
					t.Errorf("%s: %s has %d visible rows, want %d", name, tbl, n, want)
				}
			}
			return nil
		})
	}
}

func TestLLMTablesWithCheckAndGrants(t *testing.T) {
	w := setup(t)
	ctx := context.Background()
	// Scoped to tenant A / testing, try to write a budget for tenant B: WITH CHECK rejects it.
	err := w.as(t, w.a, w.envA["testing"], func(tx pgx.Tx) error {
		_, err := tx.Exec(ctx, `INSERT INTO surya.llm_budgets (tenant_id, environment_id, period_start,
			limit_micro_usd) VALUES ($1, $2, date_trunc('month', now())::date, 1)`, w.b, w.envB["prod"])
		return err
	})
	if err == nil || !strings.Contains(err.Error(), "row-level security") {
		t.Fatalf("cross-tenant budget insert: %v", err)
	}
	seedLLM(t, w, w.a, w.envA["testing"])
	for name, q := range map[string]string{
		"rewrite reservation amount": `UPDATE surya.llm_reservations SET amount_micro_usd = 1`,
		"rewrite a data key":         `UPDATE surya.tenant_data_keys SET wrapped_dek = wrapped_dek`,
		"delete budgets":             `DELETE FROM surya.llm_budgets`,
	} {
		err := w.as(t, w.a, w.envA["testing"], func(tx pgx.Tx) error { _, err := tx.Exec(ctx, q); return err })
		if err == nil || !strings.Contains(err.Error(), "permission denied") {
			t.Errorf("%s: %v", name, err)
		}
	}
}
