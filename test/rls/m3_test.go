//go:build rls

package rls

import (
	"context"
	"strings"
	"testing"

	"github.com/jackc/pgx/v5"
)

var m3Tables = []string{"tool_registry", "prompt_registry", "hitl_approvals", "a2a_tasks"}

func seedM3(t *testing.T, w *world, tenant, env string) {
	t.Helper()
	ctx := context.Background()
	h := strings.Repeat("a", 64)
	stmts := []string{
		`INSERT INTO surya.tool_registry (tenant_id, environment_id, name, server_url, access_mode, destructive,
		 requires_hitl, schema_sha256, manifest, digest, key_id, signature)
		 VALUES ($1, $2, 'demo-ops/restart_service', 'https://mcp.example/mcp', 'write', true, true, '` + h + `',
		 '{}', '` + h + `', 'k', decode(repeat('00', 64), 'hex'))`,
		`INSERT INTO surya.prompt_registry (tenant_id, environment_id, agent, commit_sha, prompt_text,
		 prompt_sha256, key_id, signature) VALUES ($1, $2, 'triage', repeat('0', 40), 'p', '` + h + `', 'k',
		 decode(repeat('00', 64), 'hex'))`,
		`INSERT INTO surya.hitl_approvals (tenant_id, environment_id, server, tool, args_sha256, requested_by,
		 expires_at) VALUES ($1, $2, 'demo-ops', 'demo-ops/restart_service', '` + h + `', 'alice', now() + interval '1 hour')`,
		`INSERT INTO surya.a2a_tasks (tenant_id, environment_id, agent, requested_by, state)
		 VALUES ($1, $2, 'triage', 'peer', 'TASK_STATE_SUBMITTED')`,
	}
	for _, s := range stmts {
		if _, err := w.db.Admin.Exec(ctx, s, tenant, env); err != nil {
			t.Fatalf("seed: %v", err)
		}
	}
}

func TestM3TablesIsolated(t *testing.T) {
	w := setup(t)
	seedM3(t, w, w.a, w.envA["testing"])
	scopes := map[string][2]string{
		"owner env": {w.a, w.envA["testing"]}, "same tenant prod": {w.a, w.envA["prod"]},
		"other tenant": {w.b, w.envB["prod"]}, "unset": {"-", ""},
	}
	for name, s := range scopes {
		_ = w.as(t, s[0], s[1], func(tx pgx.Tx) error {
			for _, tbl := range m3Tables {
				if n, want := count(t, tx, tbl), map[bool]int{true: 1, false: 0}[name == "owner env"]; n != want {
					t.Errorf("%s: %s has %d visible rows, want %d", name, tbl, n, want)
				}
			}
			return nil
		})
	}
}

func TestM3WithCheckAndGrants(t *testing.T) {
	w := setup(t)
	ctx := context.Background()
	err := w.as(t, w.a, w.envA["testing"], func(tx pgx.Tx) error {
		_, err := tx.Exec(ctx, `INSERT INTO surya.a2a_tasks (tenant_id, environment_id, agent, requested_by, state)
			VALUES ($1, $2, 'triage', 'peer', 'TASK_STATE_SUBMITTED')`, w.b, w.envB["prod"])
		return err
	})
	if err == nil || !strings.Contains(err.Error(), "row-level security") {
		t.Fatalf("cross-tenant task insert: %v", err)
	}
	seedM3(t, w, w.a, w.envA["testing"])
	for name, q := range map[string]string{
		"move a tool to another env":    `UPDATE surya.tool_registry SET environment_id = gen_random_uuid()`,
		"rename a tool":                 `UPDATE surya.tool_registry SET name = 'demo-ops/x'`,
		"rewrite a prompt":              `UPDATE surya.prompt_registry SET prompt_text = 'evil'`,
		"delete a prompt":               `DELETE FROM surya.prompt_registry`,
		"rebind an approval's digest":   `UPDATE surya.hitl_approvals SET args_sha256 = repeat('b', 64)`,
		"change an approval requester":  `UPDATE surya.hitl_approvals SET requested_by = 'bob'`,
		"delete approvals":              `DELETE FROM surya.hitl_approvals`,
		"reassign a task to other peer": `UPDATE surya.a2a_tasks SET requested_by = 'other'`,
		"delete tasks":                  `DELETE FROM surya.a2a_tasks`,
	} {
		err := w.as(t, w.a, w.envA["testing"], func(tx pgx.Tx) error { _, err := tx.Exec(ctx, q); return err })
		if err == nil || !strings.Contains(err.Error(), "permission denied") {
			t.Errorf("%s: %v", name, err)
		}
	}
	// Self-approval is impossible even for the application role (CHECK constraint).
	err = w.as(t, w.a, w.envA["testing"], func(tx pgx.Tx) error {
		_, err := tx.Exec(ctx, `UPDATE surya.hitl_approvals SET status = 'approved', decided_by = requested_by,
			decided_at = now()`)
		return err
	})
	if err == nil || !strings.Contains(err.Error(), "check constraint") {
		t.Fatalf("self approval: %v", err)
	}
}
