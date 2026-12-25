//go:build rls

package rls

import (
	"context"
	"strings"
	"testing"

	"github.com/jackc/pgx/v5"
)

var (
	m5Tenant = []string{"github_bindings", "github_deliveries", "github_pushes", "release_bundles"}
	m5Env    = []string{"release_history", "promotions", "promotion_approvals", "eval_runs", "promotion_reviews", "agent_reviews", "eval_tickets", "eval_observations"}
)

// seedM5 inserts one row in every M5 table as the admin: tenant-level rows for tenant and
// environment-scoped rows in env.
func seedM5(t *testing.T, w *world, tenant, env string) {
	t.Helper()
	ctx := context.Background()
	d := "sha256:" + strings.Repeat("d", 64)
	c := strings.Repeat("c", 40)
	stmts := []string{
		`INSERT INTO surya.github_bindings (tenant_id, id, repository_id, repository, branch, workflow, webhook_secret_env,
		 deploy_env, created_by) VALUES ($1::uuid, md5($1::uuid::text)::uuid, 1, 'a/b', 'main', '.github/workflows/r.yaml', 'SURYA_X', $2, 'x')`,
		`INSERT INTO surya.github_deliveries (tenant_id, delivery_id, binding_id, event) VALUES ($1::uuid, gen_random_uuid(), md5($1::uuid::text)::uuid, 'push')`,
		`INSERT INTO surya.github_pushes (tenant_id, binding_id, commit_sha, delivery_id) VALUES ($1::uuid, md5($1::uuid::text)::uuid, '` + c + `', gen_random_uuid())`,
		`INSERT INTO surya.release_bundles (tenant_id, digest, binding_id, commit_sha, pack_name, pack_version, content, key_id,
		 signature, submitted_by) VALUES ($1::uuid, '` + d + `', md5($1::uuid::text)::uuid, '` + c + `', 'p', '1', '{}', 'k', decode(repeat('00', 64), 'hex'), 'x')`,
		`INSERT INTO surya.release_history (tenant_id, environment_id, digest, commit_sha, action, actor)
		 VALUES ($1::uuid, $2, '` + d + `', '` + c + `', 'deploy', 'x')`,
		`INSERT INTO surya.promotions (tenant_id, environment_id, id, source_env, digest, requested_by, expires_at)
		 VALUES ($1::uuid, $2, md5($2::uuid::text)::uuid, $2::uuid, '` + d + `', 'alice', now() + interval '1 day')`,
		`INSERT INTO surya.promotion_approvals (tenant_id, environment_id, promotion_id, approver, approver_acr, requested_by)
		 VALUES ($1::uuid, $2, md5($2::uuid::text)::uuid, 'bob', 'mfa', 'alice')`,
		`INSERT INTO surya.promotion_reviews (tenant_id, environment_id, promotion_id, decision, reviewer, reviewer_acr, requested_by)
		 VALUES ($1::uuid, $2, md5($2::uuid::text)::uuid, 'approved', 'sec', 'mfa', 'alice')`,
		`INSERT INTO surya.agent_reviews (tenant_id, environment_id, id, agent, bundle_digest, outcome, reviewer, reviewed_at, key_id, signature)
		 VALUES ($1::uuid, $2, gen_random_uuid(), 'triage', '` + d + `', 'approved', 'sec', now(), 'k', decode(repeat('00', 64), 'hex'))`,
		`INSERT INTO surya.eval_runs (tenant_id, environment_id, id, digest, passed, cases_passed, cases_total, redteam_caught,
		 redteam_total, benign_flagged, results, requested_by) VALUES ($1::uuid, $2, gen_random_uuid(), '` + d + `', true, 1, 1, 1, 1, 0, '[]', 'x')`,
		`INSERT INTO surya.eval_tickets (tenant_id, environment_id, evaluation_id, digest, case_index, agent, expires_at, run_id)
		 VALUES ($1::uuid, $2::uuid, gen_random_uuid(), '` + d + `', 0, 'triage', now() + interval '1 day', $2::uuid::text)`,
		`INSERT INTO surya.eval_observations (tenant_id, environment_id, run_id, kind, detail) VALUES ($1::uuid, $2::uuid, $2::uuid::text, 'call', 'x')`,
	}
	for _, s := range stmts {
		args := []any{tenant}
		if strings.Contains(s, "$2") {
			args = append(args, env)
		}
		if _, err := w.db.Admin.Exec(ctx, s, args...); err != nil {
			t.Fatalf("seed: %v\n%s", err, s)
		}
	}
}

func TestM5TablesIsolated(t *testing.T) {
	w := setup(t)
	seedM5(t, w, w.a, w.envA["testing"])
	for name, s := range map[string][2]string{
		"owner env": {w.a, w.envA["testing"]}, "same tenant prod": {w.a, w.envA["prod"]},
		"other tenant": {w.b, w.envB["prod"]}, "unset": {"-", ""},
	} {
		_ = w.as(t, s[0], s[1], func(tx pgx.Tx) error {
			for _, tbl := range m5Tenant { // tenant-level: visible to every env of the tenant
				want := map[bool]int{true: 1, false: 0}[name == "owner env" || name == "same tenant prod"]
				if n := count(t, tx, tbl); n != want {
					t.Errorf("%s: %s has %d visible rows, want %d", name, tbl, n, want)
				}
			}
			for _, tbl := range m5Env { // a testing principal never sees prod's releases and vice versa
				if n, want := count(t, tx, tbl), map[bool]int{true: 1, false: 0}[name == "owner env"]; n != want {
					t.Errorf("%s: %s has %d visible rows, want %d", name, tbl, n, want)
				}
			}
			return nil
		})
	}
}

func TestM5InsertOnlyAndChecks(t *testing.T) {
	w := setup(t)
	ctx := context.Background()
	seedM5(t, w, w.a, w.envA["testing"])
	for name, q := range map[string]string{
		"rewrite a bundle":           `UPDATE surya.release_bundles SET content = '{"evil":1}'`,
		"delete a bundle":            `DELETE FROM surya.release_bundles`,
		"rewrite history":            `UPDATE surya.release_history SET digest = 'sha256:' || repeat('e', 64)`,
		"delete history":             `DELETE FROM surya.release_history`,
		"retarget a promotion":       `UPDATE surya.promotions SET digest = 'sha256:' || repeat('e', 64)`,
		"forge an approval":          `UPDATE surya.promotion_approvals SET approver = 'mallory'`,
		"delete approvals":           `DELETE FROM surya.promotion_approvals`,
		"forge a review":             `UPDATE surya.promotion_reviews SET reviewer = 'mallory'`,
		"drop a rejection":           `DELETE FROM surya.promotion_reviews`,
		"refresh an agent's review":  `UPDATE surya.agent_reviews SET reviewed_at = now()`,
		"delete an agent's review":   `DELETE FROM surya.agent_reviews`,
		"extend a ticket":            `UPDATE surya.eval_tickets SET expires_at = now() + interval '1 year'`,
		"give a ticket away":         `UPDATE surya.eval_tickets SET agent = 'mallory'`,
		"delete a ticket":            `DELETE FROM surya.eval_tickets`,
		"change what a gateway saw":  `UPDATE surya.eval_observations SET detail = 'y'`,
		"forget what a gateway saw":  `DELETE FROM surya.eval_observations`,
		"flip an eval":               `UPDATE surya.eval_runs SET passed = false`,
		"forget a delivery (replay)": `DELETE FROM surya.github_deliveries`,
		"forge a push":               `UPDATE surya.github_pushes SET commit_sha = repeat('e', 40)`,
		"rebind a repository":        `UPDATE surya.github_bindings SET repository_id = 2`,
		"rename an environment":      `UPDATE surya.environments SET name = 'x'`,
		"change an environment kind": `UPDATE surya.environments SET kind = 'dev'`,
	} {
		err := w.as(t, w.a, w.envA["testing"], func(tx pgx.Tx) error { _, err := tx.Exec(ctx, q); return err })
		if err == nil || !strings.Contains(err.Error(), "permission denied") {
			t.Errorf("%s: %v", name, err)
		}
	}
	a, testing, prod := w.a, w.envA["testing"], w.envA["prod"]
	for name, c := range map[string]struct {
		q    string
		args []any
	}{
		"self approval": {`INSERT INTO surya.promotion_approvals (tenant_id, environment_id, promotion_id, approver,
			approver_acr, requested_by) VALUES ($1::uuid, $2::uuid, md5($2::uuid::text)::uuid, 'alice', 'mfa', 'alice')`, []any{a, testing}},
		"requester reviews": {`INSERT INTO surya.promotion_reviews (tenant_id, environment_id, promotion_id, decision, reviewer,
			reviewer_acr, requested_by, reason) VALUES ($1::uuid, $2::uuid, md5($2::uuid::text)::uuid, 'rejected', 'alice', 'mfa', 'alice', 'x')`, []any{a, testing}},
		"rejection without a reason": {`INSERT INTO surya.promotion_reviews (tenant_id, environment_id, promotion_id, decision, reviewer,
			reviewer_acr, requested_by, reason) VALUES ($1::uuid, $2::uuid, md5($2::uuid::text)::uuid, 'rejected', 'sec', 'mfa', 'alice', ' ')`, []any{a, testing}},
		"agent review in another env": {`INSERT INTO surya.agent_reviews (tenant_id, environment_id, id, agent, bundle_digest, outcome,
			reviewer, reviewed_at, key_id, signature) VALUES ($1::uuid, $2::uuid, gen_random_uuid(), 'triage',
			'sha256:' || repeat('d', 64), 'approved', 'sec', now(), 'k', decode(repeat('00', 64), 'hex'))`, []any{a, prod}},
		"ticket in another env": {`INSERT INTO surya.eval_tickets (tenant_id, environment_id, evaluation_id, digest, case_index, agent, expires_at)
			VALUES ($1::uuid, $2::uuid, gen_random_uuid(), 'sha256:' || repeat('d', 64), 0, 'triage', now())`, []any{a, prod}},
		"observation in another env": {`INSERT INTO surya.eval_observations (tenant_id, environment_id, run_id, kind, detail)
			VALUES ($1::uuid, $2::uuid, $3::uuid::text, 'call', 'x')`, []any{a, prod, testing}},
		"history in another env": {`INSERT INTO surya.release_history (tenant_id, environment_id, digest, commit_sha, action,
			actor) VALUES ($1::uuid, $2::uuid, 'sha256:' || repeat('d', 64), repeat('c', 40), 'deploy', 'x')`, []any{a, prod}},
		"ungated prod edge": {`UPDATE surya.environments SET promote_from = $1::uuid, eval_required = false
			WHERE id = $2::uuid`, []any{testing, prod}},
	} {
		err := w.as(t, a, testing, func(tx pgx.Tx) error {
			_, err := tx.Exec(ctx, c.q, c.args...)
			return err
		})
		if err == nil || !(strings.Contains(err.Error(), "check constraint") || strings.Contains(err.Error(), "row-level security")) {
			t.Errorf("%s: %v", name, err)
		}
	}
}
