//go:build rls

// Package rls proves the database-level isolation invariants (CLAUDE.md 1, 2, 7) against a real
// PostgreSQL, connected as the runtime role surya_app.
package rls

import (
	"context"
	"strings"
	"testing"

	"github.com/jackc/pgx/v5"

	"github.com/NagaRameshKB/surya/internal/testpg"
)

const sha = "0123456789abcdef0123456789abcdef01234567"

type world struct {
	db         *testpg.DB
	a, b       string            // tenant ids
	envA, envB map[string]string // env ids by name
}

func setup(t *testing.T) *world {
	db := testpg.New(t)
	w := &world{db: db}
	w.a, w.envA = db.Seed(t, "tenant-a", map[string]string{"testing": "testing", "prod": "prod"})
	w.b, w.envB = db.Seed(t, "tenant-b", map[string]string{"prod": "prod"})
	ctx := context.Background()
	for _, d := range [][2]string{{w.a, w.envA["testing"]}, {w.a, w.envA["prod"]}, {w.b, w.envB["prod"]}} {
		_, err := db.Admin.Exec(ctx, `INSERT INTO surya.agent_deployments (tenant_id, environment_id,
			agent, commit_sha, bundle_digest, prompt_sha256) VALUES ($1, $2, 'triage', $3, $4, $5)`,
			d[0], d[1], sha, "sha256:"+strings.Repeat("a", 64), strings.Repeat("b", 64))
		if err != nil {
			t.Fatal(err)
		}
	}
	return w
}

// as runs fn as surya_app inside a transaction with the given scope ("" leaves a GUC unset).
func (w *world) as(t *testing.T, tenant, env string, fn func(pgx.Tx) error) error {
	t.Helper()
	ctx := context.Background()
	tx, err := w.db.App.Begin(ctx)
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = tx.Rollback(ctx) }()
	if tenant != "-" {
		if _, err := tx.Exec(ctx, `SELECT set_config('surya.tenant_id', $1, true),
			set_config('surya.environment_id', $2, true)`, tenant, env); err != nil {
			return err
		}
	}
	return fn(tx)
}

func count(t *testing.T, tx pgx.Tx, table string) int {
	t.Helper()
	var n int
	if err := tx.QueryRow(context.Background(), `SELECT count(*) FROM surya.`+table).Scan(&n); err != nil {
		t.Fatalf("count %s: %v", table, err)
	}
	return n
}

func TestCatalogInvariants(t *testing.T) {
	w := setup(t)
	ctx := context.Background()
	var super, bypass bool
	_ = w.db.Admin.QueryRow(ctx, `SELECT rolsuper, rolbypassrls FROM pg_roles WHERE rolname = 'surya_app'`).Scan(&super, &bypass)
	if super || bypass {
		t.Fatalf("surya_app must be NOSUPERUSER NOBYPASSRLS (super=%v bypass=%v)", super, bypass)
	}
	rows, err := w.db.Admin.Query(ctx, `
		SELECT c.relname, c.relrowsecurity, c.relforcerowsecurity, pg_get_userbyid(c.relowner),
		       EXISTS (SELECT 1 FROM pg_attribute a WHERE a.attrelid = c.oid
		               AND a.attname IN ('tenant_id', 'id') AND a.attnotnull)
		FROM pg_class c JOIN pg_namespace n ON n.oid = c.relnamespace
		WHERE n.nspname = 'surya' AND c.relkind = 'r'`)
	if err != nil {
		t.Fatal(err)
	}
	defer rows.Close()
	tables := 0
	for rows.Next() {
		var name, owner string
		var rls, force, tenantCol bool
		if err := rows.Scan(&name, &rls, &force, &owner, &tenantCol); err != nil {
			t.Fatal(err)
		}
		tables++
		if !rls || !force || owner == "surya_app" || !tenantCol {
			t.Errorf("table %s: rls=%v force=%v owner=%s tenant_col=%v", name, rls, force, owner, tenantCol)
		}
	}
	if tables < 5 {
		t.Fatalf("expected >= 5 tables in schema surya, found %d", tables)
	}
}

func TestUnsetOrEmptyScopeSeesNothing(t *testing.T) {
	w := setup(t)
	for _, scope := range [][2]string{{"-", ""}, {"", ""}} {
		_ = w.as(t, scope[0], scope[1], func(tx pgx.Tx) error {
			for _, tbl := range []string{"tenants", "environments", "agent_deployments", "secret_leases", "audit_records"} {
				if n := count(t, tx, tbl); n != 0 {
					t.Errorf("scope %q: %s returned %d rows", scope[0], tbl, n)
				}
			}
			return nil
		})
	}
	err := w.as(t, "not-a-uuid", "", func(tx pgx.Tx) error {
		var n int
		return tx.QueryRow(context.Background(), `SELECT count(*) FROM surya.environments`).Scan(&n)
	})
	if err == nil {
		t.Error("malformed tenant GUC must raise an error, not match rows")
	}
}

func TestCrossTenantIsolation(t *testing.T) {
	w := setup(t)
	ctx := context.Background()
	_ = w.as(t, w.a, w.envA["prod"], func(tx pgx.Tx) error {
		if n := count(t, tx, "tenants"); n != 1 {
			t.Errorf("tenant A sees %d tenants", n)
		}
		if n := count(t, tx, "agent_deployments"); n != 1 {
			t.Errorf("tenant A/prod sees %d deployments", n)
		}
		tag, err := tx.Exec(ctx, `UPDATE surya.agent_deployments SET agent = 'pwned' WHERE tenant_id = $1`, w.b)
		if err != nil || tag.RowsAffected() != 0 {
			t.Errorf("update of tenant B rows: %v affected=%d", err, tag.RowsAffected())
		}
		tag, err = tx.Exec(ctx, `DELETE FROM surya.agent_deployments WHERE tenant_id = $1`, w.b)
		if err != nil || tag.RowsAffected() != 0 {
			t.Errorf("delete of tenant B rows: %v affected=%d", err, tag.RowsAffected())
		}
		return nil
	})
	err := w.as(t, w.a, w.envA["prod"], func(tx pgx.Tx) error {
		_, err := tx.Exec(ctx, `INSERT INTO surya.agent_deployments (tenant_id, environment_id, agent,
			commit_sha, bundle_digest, prompt_sha256) VALUES ($1, $2, 'x', $3, $4, $5)`,
			w.b, w.envB["prod"], sha, "sha256:"+strings.Repeat("c", 64), strings.Repeat("d", 64))
		return err
	})
	if err == nil {
		t.Error("tenant A inserted a row for tenant B")
	}
	err = w.as(t, w.a, w.envA["prod"], func(tx pgx.Tx) error {
		_, err := tx.Exec(ctx, `UPDATE surya.agent_deployments SET tenant_id = $1`, w.b)
		return err
	})
	if err == nil {
		t.Error("tenant A moved its row into tenant B")
	}
}

func TestEnvironmentIsolation(t *testing.T) {
	w := setup(t)
	ctx := context.Background()
	_ = w.as(t, w.a, w.envA["testing"], func(tx pgx.Tx) error {
		var env string
		_ = tx.QueryRow(ctx, `SELECT environment_id::text FROM surya.agent_deployments`).Scan(&env)
		if env != w.envA["testing"] || count(t, tx, "agent_deployments") != 1 {
			t.Errorf("testing scope sees prod deployments")
		}
		return nil
	})
	err := w.as(t, w.a, w.envA["testing"], func(tx pgx.Tx) error {
		_, err := tx.Exec(ctx, `INSERT INTO surya.agent_deployments (tenant_id, environment_id, agent,
			commit_sha, bundle_digest, prompt_sha256) VALUES ($1, $2, 'x', $3, $4, $5)`,
			w.a, w.envA["prod"], sha, "sha256:"+strings.Repeat("e", 64), strings.Repeat("f", 64))
		return err
	})
	if err == nil {
		t.Error("testing scope wrote a prod deployment")
	}
	// Composite FK: an environment of tenant B can never be attached to a tenant A row.
	_, err = w.db.Admin.Exec(ctx, `INSERT INTO surya.agent_deployments (tenant_id, environment_id, agent,
		commit_sha, bundle_digest, prompt_sha256) VALUES ($1, $2, 'x', $3, $4, $5)`,
		w.a, w.envB["prod"], sha, "sha256:"+strings.Repeat("1", 64), strings.Repeat("2", 64))
	if err == nil {
		t.Error("tenant/environment mismatch accepted even for the admin")
	}
}

func TestAppRoleCannotEscape(t *testing.T) {
	w := setup(t)
	ctx := context.Background()
	escapes := map[string]string{
		"row_security off":    `SET LOCAL row_security = off; SELECT count(*) FROM surya.agent_deployments`,
		"disable rls":         `ALTER TABLE surya.agent_deployments DISABLE ROW LEVEL SECURITY`,
		"no force rls":        `ALTER TABLE surya.agent_deployments NO FORCE ROW LEVEL SECURITY`,
		"drop policy":         `DROP POLICY tenant_env_isolation ON surya.agent_deployments`,
		"become owner":        `SET ROLE surya_owner`,
		"create policy":       `CREATE POLICY open ON surya.tenants USING (true)`,
		"redefine scope func": `CREATE OR REPLACE FUNCTION surya.current_tenant() RETURNS uuid LANGUAGE sql AS 'SELECT NULL::uuid'`,
		"insert tenant":       `INSERT INTO surya.tenants (name) VALUES ('rogue')`,
	}
	for name, sql := range escapes {
		err := w.as(t, w.a, w.envA["prod"], func(tx pgx.Tx) error {
			_, err := tx.Exec(ctx, sql)
			return err
		})
		if err == nil {
			t.Errorf("%s: succeeded for surya_app", name)
		}
	}
}
