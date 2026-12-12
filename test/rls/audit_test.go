//go:build rls

package rls

import (
	"context"
	"testing"

	"github.com/jackc/pgx/v5"
)

func appendAudit(t *testing.T, w *world, tenant, env string, envCol any) error {
	t.Helper()
	return w.as(t, tenant, env, func(tx pgx.Tx) error {
		_, err := tx.Exec(context.Background(), `INSERT INTO surya.audit_records (tenant_id, seq,
			environment_id, occurred_at, event_type, actor, payload, prev_hash, hash)
			VALUES ($1, 999, $2, '2000-01-01', 'test.event', 'actor', '{}', 'forged', 'forged')`,
			tenant, envCol)
		if err != nil {
			return err
		}
		return tx.Commit(context.Background())
	})
}

func TestAuditLedgerIsAppendOnly(t *testing.T) {
	w := setup(t)
	ctx := context.Background()
	if err := appendAudit(t, w, w.a, w.envA["prod"], w.envA["prod"]); err != nil {
		t.Fatal(err)
	}
	var seq int64
	var prev, ts string
	_ = w.db.Admin.QueryRow(ctx, `SELECT seq, prev_hash, occurred_at::text FROM surya.audit_records
		WHERE tenant_id = $1`, w.a).Scan(&seq, &prev, &ts)
	if seq != 1 || prev == "forged" || ts == "2000-01-01 00:00:00+00" {
		t.Errorf("caller-supplied seq/hash/time must be ignored: seq=%d prev=%s ts=%s", seq, prev, ts)
	}
	mutations := []string{
		`UPDATE surya.audit_records SET payload = '{"x":1}'`,
		`DELETE FROM surya.audit_records`,
		`TRUNCATE surya.audit_records`,
	}
	for _, m := range mutations {
		if err := w.as(t, w.a, w.envA["prod"], func(tx pgx.Tx) error {
			_, err := tx.Exec(ctx, m)
			return err
		}); err == nil {
			t.Errorf("surya_app: %q succeeded", m)
		}
		// Even the owner (with the tenant scope set so RLS exposes the row) and a superuser
		// acting directly must leave the ledger unchanged.
		for _, prefix := range []string{
			"SET LOCAL ROLE surya_owner; SELECT set_config('surya.tenant_id', '" + w.a + "', true); ",
			"",
		} {
			// The owner has no UPDATE/DELETE policy, so FORCE RLS exposes zero rows to modify;
			// the triggers are the second layer that also stops a superuser.
			tx, _ := w.db.Admin.Begin(ctx)
			tag, err := tx.Exec(ctx, prefix+m)
			_ = tx.Rollback(ctx)
			if err == nil && tag.RowsAffected() != 0 {
				t.Errorf("admin with prefix %q: %q modified %d rows", prefix, m, tag.RowsAffected())
			}
		}
		var n int
		var payload string
		_ = w.db.Admin.QueryRow(ctx, `SELECT count(*), max(payload) FROM surya.audit_records
			WHERE tenant_id = $1`, w.a).Scan(&n, &payload)
		if n != 1 || payload != "{}" {
			t.Fatalf("ledger changed after %q: rows=%d payload=%s", m, n, payload)
		}
	}
}

func TestAuditScopeRules(t *testing.T) {
	w := setup(t)
	if err := appendAudit(t, w, w.a, w.envA["testing"], w.envA["prod"]); err == nil {
		t.Error("testing scope forged a prod audit event")
	}
	if err := appendAudit(t, w, w.a, w.envA["prod"], nil); err != nil {
		t.Errorf("tenant-level event: %v", err)
	}
	if err := appendAudit(t, w, w.b, w.envB["prod"], w.envB["prod"]); err != nil {
		t.Fatal(err)
	}
	_ = w.as(t, w.a, w.envA["testing"], func(tx pgx.Tx) error {
		if n := count(t, tx, "audit_records"); n != 1 {
			t.Errorf("tenant A sees %d audit rows, want only its own 1", n)
		}
		return nil
	})
	ctx := context.Background()
	tx, _ := w.db.Auditor.Begin(ctx)
	defer func() { _ = tx.Rollback(ctx) }()
	_, err := tx.Exec(ctx, `INSERT INTO surya.audit_records (tenant_id, seq, occurred_at, event_type,
		actor, payload, prev_hash, hash) VALUES ($1, 0, now(), 'x', 'a', '{}', '', '')`, w.a)
	if err == nil {
		t.Error("auditor role must not write")
	}
}
