package dbmigrate_test

import (
	"context"
	"testing"
	"testing/fstest"

	"github.com/jackc/pgx/v5"

	"github.com/NagaRameshKB/surya/internal/dbmigrate"
	"github.com/NagaRameshKB/surya/internal/testpg"
	"github.com/NagaRameshKB/surya/migrations"
)

func TestApplyIsIdempotentAndAtomic(t *testing.T) {
	db := testpg.New(t) // already migrated once
	ctx := context.Background()
	conn, err := pgx.ConnectConfig(ctx, db.ConnConfigAs(""))
	if err != nil {
		t.Fatal(err)
	}
	defer conn.Close(ctx)
	applied, err := dbmigrate.Apply(ctx, conn, migrations.FS)
	if err != nil || len(applied) != 0 {
		t.Fatalf("re-apply must be a no-op: %v %v", applied, err)
	}
	bad := fstest.MapFS{"9999_bad.sql": {Data: []byte("CREATE TABLE public.half (id int); SELEC broken;")}}
	if _, err := dbmigrate.Apply(ctx, conn, bad); err == nil {
		t.Fatal("broken migration must fail")
	}
	var exists bool
	_ = conn.QueryRow(ctx, `SELECT to_regclass('public.half') IS NOT NULL`).Scan(&exists)
	if exists {
		t.Fatal("failed migration left partial state")
	}
	ok := fstest.MapFS{"9998_ok.sql": {Data: []byte("CREATE TABLE public.whole (id int);")}}
	if applied, err := dbmigrate.Apply(ctx, conn, ok); err != nil || len(applied) != 1 {
		t.Fatalf("good migration: %v %v", applied, err)
	}
}
