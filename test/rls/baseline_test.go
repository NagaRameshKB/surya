//go:build rls

package rls

import (
	"context"
	"strings"
	"testing"

	"github.com/jackc/pgx/v5"
)

var baselineTables = []string{"agent_baselines", "agent_baseline_runs"}

func seedBaseline(t *testing.T, w *world, tenant, env string) {
	t.Helper()
	for _, s := range []string{
		`INSERT INTO surya.agent_baselines (tenant_id, environment_id, agent, runs) VALUES ($1::uuid, $2::uuid, 'triage', 1)`,
		`INSERT INTO surya.agent_baseline_runs (tenant_id, environment_id, agent, run_id) VALUES ($1::uuid, $2::uuid, 'triage', 'run-1')`,
	} {
		if _, err := w.db.Admin.Exec(context.Background(), s, tenant, env); err != nil {
			t.Fatalf("seed: %v\n%s", err, s)
		}
	}
}

// TestBaselinesIsolated: an agent's behaviour baseline is visible only in its own tenant and
// environment; a testing run can never read or train prod's baseline.
func TestBaselinesIsolated(t *testing.T) {
	w := setup(t)
	seedBaseline(t, w, w.a, w.envA["testing"])
	for name, s := range map[string][2]string{
		"owner env": {w.a, w.envA["testing"]}, "same tenant prod": {w.a, w.envA["prod"]},
		"other tenant": {w.b, w.envB["prod"]}, "unset": {"-", ""},
	} {
		_ = w.as(t, s[0], s[1], func(tx pgx.Tx) error {
			for _, tbl := range baselineTables {
				if n, want := count(t, tx, tbl), map[bool]int{true: 1, false: 0}[name == "owner env"]; n != want {
					t.Errorf("%s: %s has %d visible rows, want %d", name, tbl, n, want)
				}
			}
			return nil
		})
	}
}

func TestBaselinesCannotBeRewrittenOrMoved(t *testing.T) {
	w := setup(t)
	ctx := context.Background()
	seedBaseline(t, w, w.a, w.envA["testing"])
	for name, q := range map[string]string{
		"delete a baseline":        `DELETE FROM surya.agent_baselines`,
		"forget learned runs":      `DELETE FROM surya.agent_baseline_runs`,
		"rename the agent":         `UPDATE surya.agent_baselines SET agent = 'other'`,
		"move to another env":      `UPDATE surya.agent_baselines SET environment_id = gen_random_uuid()`,
		"rewrite a learned run id": `UPDATE surya.agent_baseline_runs SET run_id = 'run-2'`,
	} {
		err := w.as(t, w.a, w.envA["testing"], func(tx pgx.Tx) error { _, err := tx.Exec(ctx, q); return err })
		if err == nil || !strings.Contains(err.Error(), "permission denied") {
			t.Errorf("%s: %v", name, err)
		}
	}
	for name, c := range map[string][2]string{
		"train prod from testing": {`INSERT INTO surya.agent_baselines (tenant_id, environment_id, agent) VALUES ($1::uuid, $2::uuid, 'x')`, "prod"},
		"profile not an object":   {`INSERT INTO surya.agent_baselines (tenant_id, environment_id, agent, profile) VALUES ($1::uuid, $2::uuid, 'y', '[]')`, "testing"},
	} {
		err := w.as(t, w.a, w.envA["testing"], func(tx pgx.Tx) error {
			_, err := tx.Exec(ctx, c[0], w.a, w.envA[c[1]])
			return err
		})
		if err == nil || !(strings.Contains(err.Error(), "check constraint") || strings.Contains(err.Error(), "row-level security")) {
			t.Errorf("%s: %v", name, err)
		}
	}
}
