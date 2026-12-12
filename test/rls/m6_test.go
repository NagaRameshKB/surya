//go:build rls

package rls

import (
	"context"
	"strings"
	"testing"

	"github.com/jackc/pgx/v5"
)

var m6Env = []string{"agent_runs", "trace_events"}

func seedM6(t *testing.T, w *world, tenant, env string) {
	t.Helper()
	ctx := context.Background()
	for _, s := range []string{
		`INSERT INTO surya.agent_runs (tenant_id, environment_id, id, agent, requested_by, state)
		 VALUES ($1::uuid, $2::uuid, 'run-1', 'triage', 'alice', 'TASK_STATE_WORKING')`,
		`INSERT INTO surya.trace_events (tenant_id, environment_id, trace_id, span_id, run_id, agent, kind)
		 VALUES ($1::uuid, $2::uuid, repeat('a', 32), repeat('b', 16), 'run-1', 'triage', 'plan')`,
	} {
		if _, err := w.db.Admin.Exec(ctx, s, tenant, env); err != nil {
			t.Fatalf("seed: %v\n%s", err, s)
		}
	}
}

// TestM6RunsAndTracesIsolated: a run and its traces are visible only in their own tenant and
// environment; a testing principal never reads prod's decision traces.
func TestM6RunsAndTracesIsolated(t *testing.T) {
	w := setup(t)
	seedM6(t, w, w.a, w.envA["testing"])
	for name, s := range map[string][2]string{
		"owner env": {w.a, w.envA["testing"]}, "same tenant prod": {w.a, w.envA["prod"]},
		"other tenant": {w.b, w.envB["prod"]}, "unset": {"-", ""},
	} {
		_ = w.as(t, s[0], s[1], func(tx pgx.Tx) error {
			for _, tbl := range m6Env {
				if n, want := count(t, tx, tbl), map[bool]int{true: 1, false: 0}[name == "owner env"]; n != want {
					t.Errorf("%s: %s has %d visible rows, want %d", name, tbl, n, want)
				}
			}
			return nil
		})
	}
}

func TestM6TracesInsertOnly(t *testing.T) {
	w := setup(t)
	ctx := context.Background()
	seedM6(t, w, w.a, w.envA["testing"])
	for name, q := range map[string]string{
		"rewrite a trace":      `UPDATE surya.trace_events SET reasoning_summary = 'nothing happened'`,
		"delete traces":        `DELETE FROM surya.trace_events`,
		"delete a run":         `DELETE FROM surya.agent_runs`,
		"rename a run's agent": `UPDATE surya.agent_runs SET agent = 'other'`,
		"move a run":           `UPDATE surya.agent_runs SET environment_id = gen_random_uuid()`,
	} {
		err := w.as(t, w.a, w.envA["testing"], func(tx pgx.Tx) error { _, err := tx.Exec(ctx, q); return err })
		if err == nil || !strings.Contains(err.Error(), "permission denied") {
			t.Errorf("%s: %v", name, err)
		}
	}
	env := map[string]string{"trace in another env": w.envA["prod"], "run in another env": w.envA["prod"]}
	for name, q := range map[string]string{
		"trace in another env": `INSERT INTO surya.trace_events (tenant_id, environment_id, trace_id, span_id, run_id, agent, kind)
			VALUES ($1::uuid, $2::uuid, repeat('a', 32), repeat('b', 16), 'r', 'a', 'plan')`,
		"unknown decision kind": `INSERT INTO surya.trace_events (tenant_id, environment_id, trace_id, span_id, run_id, agent, kind)
			VALUES ($1::uuid, $2::uuid, repeat('a', 32), repeat('b', 16), 'r', 'a', 'musing')`,
		"run in another env": `INSERT INTO surya.agent_runs (tenant_id, environment_id, id, agent, requested_by, state)
			VALUES ($1::uuid, $2::uuid, 'run-9', 'a', 'x', 'TASK_STATE_WORKING')`,
	} {
		err := w.as(t, w.a, w.envA["testing"], func(tx pgx.Tx) error {
			target := w.envA["testing"]
			if e, ok := env[name]; ok {
				target = e
			}
			_, err := tx.Exec(ctx, q, w.a, target)
			return err
		})
		if err == nil || !(strings.Contains(err.Error(), "check constraint") || strings.Contains(err.Error(), "row-level security")) {
			t.Errorf("%s: %v", name, err)
		}
	}
}
