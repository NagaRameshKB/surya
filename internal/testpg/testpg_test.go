package testpg_test

import (
	"context"
	"fmt"
	"testing"

	"github.com/jackc/pgx/v5"

	"github.com/NagaRameshKB/surya/internal/testpg"
	"github.com/NagaRameshKB/surya/migrations"
)

// TestMigrateSerialisesRoleChanges migrates several databases of one cluster at the same time,
// as concurrently running test packages do. The migrations alter cluster-wide roles, so without
// the lock some of them fail with "tuple concurrently updated".
func TestMigrateSerialisesRoleChanges(t *testing.T) {
	db := testpg.New(t)
	ctx := context.Background()
	conns := make([]*pgx.Conn, 8)
	for i := range conns {
		name := fmt.Sprintf("%s_%d", db.Name, i)
		if _, err := db.Admin.Exec(ctx, `CREATE DATABASE `+name); err != nil {
			t.Fatal(err)
		}
		t.Cleanup(func() { _, _ = db.Admin.Exec(ctx, `DROP DATABASE `+name+` WITH (FORCE)`) })
		cf := db.ConnConfigAs("")
		cf.Database = name
		conn, err := pgx.ConnectConfig(ctx, cf)
		if err != nil {
			t.Fatal(err)
		}
		t.Cleanup(func() { _ = conn.Close(ctx) })
		conns[i] = conn
	}
	t.Run("concurrent", func(t *testing.T) {
		for i, conn := range conns {
			t.Run(fmt.Sprint(i), func(t *testing.T) {
				t.Parallel()
				testpg.Migrate(t, conn, migrations.FS)
			})
		}
	})
}
