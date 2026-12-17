//go:build rls

package rls

import (
	"context"
	"strings"
	"testing"

	"github.com/jackc/pgx/v5"
)

// lease inserts a lease for (tenant, env); due leases expired nine minutes ago.
func lease(t *testing.T, w *world, tenant, env, id string, due bool) {
	t.Helper()
	offset := "interval '0'"
	if due {
		offset = "interval '-10 minutes'"
	}
	if _, err := w.db.Admin.Exec(context.Background(), `INSERT INTO surya.secret_leases (tenant_id, environment_id,
		id, lease_digest, task_id, tool, target, backend, issued_at, expires_at)
		VALUES ($1, $2, $3, $4, 'task', 'demo/read', 'orders', 'vault', now() + `+offset+`, now() + `+offset+` + interval '60 seconds')`,
		tenant, env, id, strings.Repeat("c", 64)); err != nil {
		t.Fatal(err)
	}
}

// TestReaperSeesOnlyDueScopes (issue #45): the lease reaper's discovery returns only the scope
// ids of due leases and nothing else; its role cannot read other rows or columns, cannot log
// in, holds no bypass, and surya_app gains nothing but the function's three columns.
func TestReaperSeesOnlyDueScopes(t *testing.T) {
	w := setup(t)
	ctx := context.Background()
	lease(t, w, w.a, w.envA["testing"], "00000000-0000-4000-8000-0000000000d1", true)
	lease(t, w, w.a, w.envA["prod"], "00000000-0000-4000-8000-0000000000d2", false)
	lease(t, w, w.b, w.envB["prod"], "00000000-0000-4000-8000-0000000000d3", true)

	// surya_app, with no scope: the function returns exactly the two due scopes, ids only.
	_ = w.as(t, "-", "", func(tx pgx.Tx) error {
		cols, err := tx.Query(ctx, `SELECT * FROM surya.due_lease_scopes(10) LIMIT 0`)
		if err != nil {
			t.Fatal(err)
		}
		if n := len(cols.FieldDescriptions()); n != 3 {
			t.Fatalf("due_lease_scopes returns %d columns, want 3 (scope ids and kind)", n)
		}
		cols.Close()
		rows, err := tx.Query(ctx, `SELECT tenant_id::text, environment_id::text, kind FROM surya.due_lease_scopes(10)`)
		if err != nil {
			t.Fatal(err)
		}
		defer rows.Close()
		got := map[string]string{}
		for rows.Next() {
			var tenant, env, kind string
			if err := rows.Scan(&tenant, &env, &kind); err != nil {
				t.Fatal(err)
			}
			got[env] = tenant + "/" + kind
		}
		if len(got) != 2 || got[w.envA["testing"]] != w.a+"/testing" || got[w.envB["prod"]] != w.b+"/prod" {
			t.Fatalf("due scopes %v", got)
		}
		if count(t, tx, "secret_leases") != 0 {
			t.Fatal("surya_app without a scope sees leases")
		}
		return nil
	})
	// The limit is clamped: 0 still returns one scope, never all of them unbounded.
	var n int
	_ = w.as(t, "-", "", func(tx pgx.Tx) error {
		return tx.QueryRow(ctx, `SELECT count(*) FROM surya.due_lease_scopes(0)`).Scan(&n)
	})
	if n != 1 {
		t.Fatalf("due_lease_scopes(0) returned %d scopes, want 1", n)
	}
	// surya_app cannot become the reaper.
	if err := w.as(t, "-", "", func(tx pgx.Tx) error {
		_, err := tx.Exec(ctx, `SET LOCAL ROLE surya_reaper`)
		return err
	}); err == nil {
		t.Fatal("surya_app can SET ROLE surya_reaper")
	}

	// As surya_reaper itself (admin connection): due rows only, granted columns only.
	tx, err := w.db.Admin.Begin(ctx)
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = tx.Rollback(ctx) }()
	if _, err := tx.Exec(ctx, `SET LOCAL ROLE surya_reaper`); err != nil {
		t.Fatal(err)
	}
	if err := tx.QueryRow(ctx, `SELECT count(*) FROM surya.secret_leases`).Scan(&n); err != nil || n != 2 {
		t.Fatalf("reaper sees %d lease rows (%v), want the 2 due ones", n, err)
	}
	for _, q := range []string{
		`SELECT id FROM surya.secret_leases`, `SELECT task_id FROM surya.secret_leases`,
		`SELECT name FROM surya.environments`, `SELECT 1 FROM surya.audit_records`, `SELECT 1 FROM surya.tenants`,
		`UPDATE surya.secret_leases SET revoked_at = now()`, `CREATE TABLE surya.x (id int)`,
	} {
		if _, err := tx.Exec(ctx, "SAVEPOINT s"); err != nil {
			t.Fatal(err)
		}
		if _, err := tx.Exec(ctx, q); err == nil {
			t.Errorf("surya_reaper may run %q", q)
		}
		if _, err := tx.Exec(ctx, "ROLLBACK TO SAVEPOINT s"); err != nil {
			t.Fatal(err)
		}
	}

	var login, super, bypass, definer bool
	var owner string
	if err := w.db.Admin.QueryRow(ctx, `SELECT r.rolcanlogin, r.rolsuper, r.rolbypassrls, p.prosecdef, pg_get_userbyid(p.proowner)
		FROM pg_roles r, pg_proc p WHERE r.rolname = 'surya_reaper' AND p.proname = 'due_lease_scopes'`).Scan(&login, &super, &bypass, &definer, &owner); err != nil {
		t.Fatal(err)
	}
	if login || super || bypass || !definer || owner != "surya_reaper" {
		t.Fatalf("surya_reaper login=%v super=%v bypass=%v; function definer=%v owner=%s", login, super, bypass, definer, owner)
	}
}
