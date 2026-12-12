package audit_test

import (
	"context"
	"errors"
	"fmt"
	"sync"
	"testing"

	"github.com/jackc/pgx/v5"

	"github.com/NagaRameshKB/surya/internal/audit"
	"github.com/NagaRameshKB/surya/internal/tenancy"
	"github.com/NagaRameshKB/surya/internal/testpg"
)

func principalCtx(tenant, env string) context.Context {
	return tenancy.WithPrincipal(context.Background(), tenancy.Principal{
		Issuer: "https://idp", Subject: "alice", TenantID: tenant, EnvironmentID: env, EnvKind: "dev",
	})
}

func appendN(t *testing.T, db *testpg.DB, ctx context.Context, n int) {
	t.Helper()
	for i := 0; i < n; i++ {
		err := tenancy.WithTx(ctx, db.App, func(tx pgx.Tx) error {
			_, err := audit.Append(ctx, tx, audit.Event{Type: "test.event", Payload: map[string]any{"i": i}})
			return err
		})
		if err != nil {
			t.Fatal(err)
		}
	}
}

func verifyDB(t *testing.T, db *testpg.DB, tenant string, anchor *audit.Head) (audit.Head, error) {
	t.Helper()
	v := audit.NewVerifier(tenant, anchor)
	if err := audit.ReadChain(context.Background(), db.Auditor, tenant, v.Next); err != nil {
		return audit.Head{}, err
	}
	return v.Finish()
}

func TestAppendAndVerifyAgainstDatabaseTrigger(t *testing.T) {
	db := testpg.New(t)
	tid, envs := db.Seed(t, "acme", map[string]string{"dev": "dev"})
	ctx := principalCtx(tid, envs["dev"])
	var first audit.Record
	err := tenancy.WithTx(ctx, db.App, func(tx pgx.Tx) error {
		var err error
		first, err = audit.Append(ctx, tx, audit.Event{
			Type: "tenant.configured", TenantLevel: true,
			SystemActor: "envmgr", Payload: nil,
		})
		return err
	})
	if err != nil {
		t.Fatal(err)
	}
	if first.Seq != 1 || first.PrevHash != audit.GenesisHash || first.Actor != "system:envmgr" ||
		first.EnvironmentID != "" || first.Hash != audit.ComputeHash(first) {
		t.Fatalf("first record: %+v", first)
	}
	appendN(t, db, ctx, 4)
	h, err := verifyDB(t, db, tid, nil)
	if err != nil || h.Seq != 5 {
		t.Fatalf("verify: %v %v", h, err)
	}
	if _, err := verifyDB(t, db, tid, &audit.Head{Seq: 9, Hash: h.Hash}); !errors.Is(err, audit.ErrTampered) {
		t.Error("anchor beyond head must fail")
	}
}

func TestConcurrentAppendsNeverFork(t *testing.T) {
	db := testpg.New(t)
	tid, envs := db.Seed(t, "acme", map[string]string{"dev": "dev"})
	ctx := principalCtx(tid, envs["dev"])
	var wg sync.WaitGroup
	errs := make(chan error, 40)
	for i := 0; i < 40; i++ {
		wg.Add(1)
		go func(i int) {
			defer wg.Done()
			errs <- tenancy.WithTx(ctx, db.App, func(tx pgx.Tx) error {
				_, err := audit.Append(ctx, tx, audit.Event{Type: "test.concurrent", Payload: map[string]any{"i": i}})
				return err
			})
		}(i)
	}
	wg.Wait()
	close(errs)
	for err := range errs {
		if err != nil {
			t.Fatal(err)
		}
	}
	if h, err := verifyDB(t, db, tid, nil); err != nil || h.Seq != 40 {
		t.Fatalf("concurrent chain: %v %v", h, err)
	}
}

func TestSuperuserTamperingIsDetected(t *testing.T) {
	db := testpg.New(t)
	tid, envs := db.Seed(t, "acme", map[string]string{"dev": "dev"})
	ctx := principalCtx(tid, envs["dev"])
	appendN(t, db, ctx, 5)
	if _, err := verifyDB(t, db, tid, nil); err != nil {
		t.Fatal(err)
	}
	// Only a superuser can get past the immutability triggers, and only by disabling them.
	attack := func(db *testpg.DB, sql string) {
		t.Helper()
		bg := context.Background()
		for _, s := range []string{
			`ALTER TABLE surya.audit_records DISABLE TRIGGER USER`, sql,
			`ALTER TABLE surya.audit_records ENABLE TRIGGER USER`,
		} {
			if _, err := db.Admin.Exec(bg, s); err != nil {
				t.Fatalf("%s: %v", s, err)
			}
		}
	}
	attack(db, fmt.Sprintf(`UPDATE surya.audit_records SET payload = '{"i":42}' WHERE tenant_id = '%s' AND seq = 3`, tid))
	if _, err := verifyDB(t, db, tid, nil); !errors.Is(err, audit.ErrTampered) {
		t.Errorf("payload edit not detected: %v", err)
	}
	db2 := testpg.New(t)
	tid2, envs2 := db2.Seed(t, "acme", map[string]string{"dev": "dev"})
	ctx2 := principalCtx(tid2, envs2["dev"])
	appendN(t, db2, ctx2, 5)
	head2, _ := verifyDB(t, db2, tid2, nil)
	attack(db2, fmt.Sprintf(`DELETE FROM surya.audit_records WHERE tenant_id = '%s' AND seq >= 4`, tid2))
	if _, err := verifyDB(t, db2, tid2, nil); err != nil {
		t.Fatalf("tail truncation is self-consistent without an anchor: %v", err)
	}
	if _, err := verifyDB(t, db2, tid2, &head2); !errors.Is(err, audit.ErrTampered) {
		t.Errorf("tail truncation not detected with anchor: %v", err)
	}
}

func TestAppendFailsClosed(t *testing.T) {
	db := testpg.New(t)
	tid, envs := db.Seed(t, "acme", map[string]string{"dev": "dev"})
	ctx := principalCtx(tid, envs["dev"])
	err := tenancy.WithTx(ctx, db.App, func(tx pgx.Tx) error {
		_, err := audit.Append(ctx, tx, audit.Event{})
		return err
	})
	if !errors.Is(err, audit.ErrInvalidEvent) {
		t.Errorf("empty type: %v", err)
	}
	err = tenancy.WithTx(ctx, db.App, func(tx pgx.Tx) error {
		_, err := audit.Append(ctx, tx, audit.Event{Type: "x", Payload: map[string]any{"f": func() {}}})
		return err
	})
	if !errors.Is(err, audit.ErrInvalidEvent) {
		t.Errorf("bad payload: %v", err)
	}
	err = tenancy.WithTx(ctx, db.App, func(tx pgx.Tx) error {
		_, err := audit.Append(ctx, tx, audit.Event{Type: "Bad Type!"})
		return err
	})
	if err == nil {
		t.Error("event type failing the DB check must fail")
	}
	if _, err := audit.Append(context.Background(), nil, audit.Event{Type: "x"}); !errors.Is(err, tenancy.ErrNoPrincipal) {
		t.Errorf("no principal: %v", err)
	}
	if err := audit.ReadChain(context.Background(), db.Auditor, "not-a-uuid", func(audit.Record) error { return nil }); err == nil {
		t.Error("malformed tenant must fail closed")
	}
}
