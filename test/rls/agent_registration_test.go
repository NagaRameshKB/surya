//go:build rls

package rls

import (
	"context"
	"strings"
	"testing"

	"github.com/jackc/pgx/v5"
)

// seedRegistration adds an agent record, a current release and a name to seedM5's rows.
func seedRegistration(t *testing.T, w *world, tenant, env string) {
	t.Helper()
	seedM5(t, w, tenant, env)
	for _, s := range []string{
		`INSERT INTO surya.agent_registry (tenant_id, environment_id, name, pack_name, commit_sha, bundle_digest, record, key_id, signature)
		 VALUES ($1::uuid, $2::uuid, 'triage', 'p', repeat('c', 40), 'sha256:' || repeat('d', 64), '{}', 'k', decode(repeat('00', 64), 'hex'))`,
		`INSERT INTO surya.agent_logins (tenant_id, environment_id, issuer, subject, agent, status, requested_by, key_id, signature)
		 VALUES ($1::uuid, $2::uuid, 'https://idp', 'svc', 'triage', 'active', 'a', 'k', decode(repeat('00', 64), 'hex'))`,
		`INSERT INTO surya.agent_budgets (tenant_id, environment_id, agent, period_start, spent_micro_usd)
		 VALUES ($1::uuid, $2::uuid, 'triage', date_trunc('month', now())::date, 5)`,
		`INSERT INTO surya.agent_budget_limits (tenant_id, environment_id, agent, limit_micro_usd, set_by)
		 VALUES ($1::uuid, $2::uuid, 'triage', 10, 'a')`,
		`INSERT INTO surya.release_current (tenant_id, environment_id, pack_name, release_id)
		 SELECT tenant_id, environment_id, 'p', id FROM surya.release_history WHERE tenant_id = $1::uuid AND environment_id = $2::uuid`,
		`INSERT INTO surya.release_names (tenant_id, kind, name, repository_id)
		 SELECT tenant_id, 'agent', 'triage', 1 FROM surya.environments WHERE tenant_id = $1::uuid AND id = $2::uuid`,
	} {
		if _, err := w.db.Admin.Exec(context.Background(), s, tenant, env); err != nil {
			t.Fatalf("seed: %v\n%s", err, s)
		}
	}
}

func TestAgentRegistrationIsolated(t *testing.T) {
	w := setup(t)
	seedRegistration(t, w, w.a, w.envA["testing"])
	for name, c := range map[string]struct {
		tenant, env       string
		inEnv, tenantWide int
	}{
		"owner env":        {w.a, w.envA["testing"], 1, 1},
		"same tenant prod": {w.a, w.envA["prod"], 0, 1},
		"other tenant":     {w.b, w.envB["prod"], 0, 0},
		"unset":            {"-", "", 0, 0},
	} {
		_ = w.as(t, c.tenant, c.env, func(tx pgx.Tx) error {
			for tbl, want := range map[string]int{"agent_registry": c.inEnv, "agent_logins": c.inEnv, "agent_budgets": c.inEnv, "agent_budget_limits": c.inEnv, "release_current": c.inEnv, "release_names": c.tenantWide} {
				if n := count(t, tx, tbl); n != want {
					t.Errorf("%s: %s has %d visible rows, want %d", name, tbl, n, want)
				}
			}
			return nil
		})
	}
}

func TestAgentRegistrationCannotBeMovedOrErased(t *testing.T) {
	w := setup(t)
	seedRegistration(t, w, w.a, w.envA["testing"])
	for name, c := range map[string]struct{ sql, want string }{
		"erase a record":         {`DELETE FROM surya.agent_registry`, "permission denied"},
		"rename a record":        {`UPDATE surya.agent_registry SET name = 'other'`, "permission denied"},
		"move a record":          {`UPDATE surya.agent_registry SET environment_id = '` + w.envA["prod"] + `'`, "permission denied"},
		"move a login":           {`UPDATE surya.agent_logins SET environment_id = '` + w.envA["prod"] + `'`, "permission denied"},
		"give a login away":      {`UPDATE surya.agent_logins SET agent = 'other'`, "permission denied"},
		"login in prod":          {`INSERT INTO surya.agent_logins SELECT tenant_id, '` + w.envA["prod"] + `', issuer, subject, id, agent, status, requested_by, confirmed_by, key_id, signature FROM surya.agent_logins`, "row-level security"},
		"erase spend":            {`DELETE FROM surya.agent_budgets`, "permission denied"},
		"spend as another agent": {`UPDATE surya.agent_budgets SET agent = 'other'`, "permission denied"},
		"spend in prod":          {`INSERT INTO surya.agent_budgets SELECT tenant_id, '` + w.envA["prod"] + `', agent, period_start FROM surya.agent_budgets`, "row-level security"},
		"move a budget limit":    {`UPDATE surya.agent_budget_limits SET environment_id = '` + w.envA["prod"] + `'`, "permission denied"},
		"budget limit in prod":   {`INSERT INTO surya.agent_budget_limits SELECT tenant_id, '` + w.envA["prod"] + `', agent, limit_micro_usd, set_by FROM surya.agent_budget_limits`, "row-level security"},
		"change the launcher":    {`UPDATE surya.agent_runs SET launched_by = 'x'`, "permission denied"},
		"change the agent":       {`UPDATE surya.hitl_approvals SET agent = ''`, "permission denied"},
		"restart a run's clock":  {`UPDATE surya.agent_runs SET started_at = now()`, "permission denied"},
		"take a name":            {`UPDATE surya.release_names SET repository_id = 2`, "permission denied"},
		"free a name":            {`DELETE FROM surya.release_names`, "permission denied"},
		"rename a current pack":  {`UPDATE surya.release_current SET pack_name = 'q'`, "permission denied"},
		"register in prod":       {`INSERT INTO surya.agent_registry SELECT tenant_id, '` + w.envA["prod"] + `', name, pack_name, commit_sha, bundle_digest, record, key_id, signature FROM surya.agent_registry`, "row-level security"},
		"name in another tenant": {`INSERT INTO surya.release_names VALUES ('` + w.b + `', 'agent', 'x', 1)`, "row-level security"},
	} {
		err := w.as(t, w.a, w.envA["testing"], func(tx pgx.Tx) error {
			_, err := tx.Exec(context.Background(), c.sql)
			return err
		})
		if err == nil || !strings.Contains(err.Error(), c.want) {
			t.Errorf("%s: %v", name, err)
		}
	}
}

// What a run read and did is seen only in its own environment, and a stored flow cannot be moved
// to another run, whose sentinel would then judge the wrong one.
func TestRunFlowsIsolated(t *testing.T) {
	w := setup(t)
	seedM6(t, w, w.a, w.envA["testing"])
	if _, err := w.db.Admin.Exec(context.Background(), `INSERT INTO surya.agent_run_flows (tenant_id, environment_id, run_id, sealed)
		SELECT tenant_id, environment_id, id, 'x' FROM surya.agent_runs LIMIT 1`); err != nil {
		t.Fatal(err)
	}
	for name, c := range map[string]struct {
		tenant, env string
		want        int
	}{
		"owner env": {w.a, w.envA["testing"], 1}, "same tenant prod": {w.a, w.envA["prod"], 0},
		"other tenant": {w.b, w.envB["prod"], 0}, "unset": {"-", "", 0},
	} {
		_ = w.as(t, c.tenant, c.env, func(tx pgx.Tx) error {
			if n := count(t, tx, "agent_run_flows"); n != c.want {
				t.Errorf("%s: %d visible rows, want %d", name, n, c.want)
			}
			return nil
		})
	}
	for name, c := range map[string]struct{ sql, want string }{
		"move to another run": {`UPDATE surya.agent_run_flows SET run_id = 'x'`, "permission denied"},
		"move to prod":        {`UPDATE surya.agent_run_flows SET environment_id = '` + w.envA["prod"] + `'`, "permission denied"},
		"write in prod": {`INSERT INTO surya.agent_run_flows (tenant_id, environment_id, run_id, sealed)
			SELECT tenant_id, '` + w.envA["prod"] + `', run_id, sealed FROM surya.agent_run_flows`, "row-level security"},
		"a run that is not there": {`INSERT INTO surya.agent_run_flows (tenant_id, environment_id, run_id, sealed)
			SELECT tenant_id, environment_id, 'none', sealed FROM surya.agent_run_flows`, "foreign key"},
		"without a limit": {`UPDATE surya.agent_run_flows SET sealed = decode(repeat('00', 400001), 'hex')`, "check constraint"},
	} {
		err := w.as(t, w.a, w.envA["testing"], func(tx pgx.Tx) error {
			_, err := tx.Exec(context.Background(), c.sql)
			return err
		})
		if err == nil || !strings.Contains(err.Error(), c.want) {
			t.Errorf("%s: %v", name, err)
		}
	}
}
