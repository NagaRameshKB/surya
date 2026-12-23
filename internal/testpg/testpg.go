// Package testpg provisions a throw-away, fully migrated PostgreSQL database for tests.
// The administrative DSN comes from SURYA_TEST_PG_DSN (keyword/value or URL form, no password
// in the repository). Without it, tests that need a database are skipped and the coverage
// gate fails, so `make` always provides one (scripts/pg-test.sh or the CI service).
package testpg

import (
	"context"
	"crypto/rand"
	"encoding/hex"
	"os"
	"testing"
	"time"

	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgxpool"

	"github.com/NagaRameshKB/surya/internal/dbmigrate"
	"github.com/NagaRameshKB/surya/migrations"
)

// DB is one migrated database with connections for each role.
type DB struct {
	Name    string
	Admin   *pgxpool.Pool // superuser-equivalent; setup and backends only
	App     *pgxpool.Pool // surya_app: subject to FORCE RLS
	Auditor *pgxpool.Pool // surya_auditor: SELECT on the ledger only
	adminCf *pgx.ConnConfig
}

// New creates and migrates a fresh database and drops it when the test ends.
func New(t testing.TB) *DB {
	t.Helper()
	dsn := os.Getenv("SURYA_TEST_PG_DSN")
	if dsn == "" {
		t.Skip("SURYA_TEST_PG_DSN not set; run via make (it starts a local PostgreSQL)")
	}
	ctx, cancel := context.WithTimeout(context.Background(), 60*time.Second)
	defer cancel()
	root, err := pgx.Connect(ctx, dsn)
	if err != nil {
		t.Fatalf("testpg: connect admin: %v", err)
	}
	defer root.Close(ctx)
	defer lockMigrations(t, ctx, root)()

	b := make([]byte, 6)
	_, _ = rand.Read(b)
	name := "surya_t_" + hex.EncodeToString(b)
	if _, err := root.Exec(ctx, `CREATE DATABASE `+name); err != nil {
		t.Fatalf("testpg: create db: %v", err)
	}
	cf := root.Config().Copy()
	cf.Database = name
	mig, err := pgx.ConnectConfig(ctx, cf)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := dbmigrate.Apply(ctx, mig, migrations.FS); err != nil {
		t.Fatalf("testpg: migrate: %v", err)
	}
	_ = mig.Close(ctx)

	db := &DB{Name: name, adminCf: cf}
	db.Admin = db.pool(t, ctx, "")
	db.App = db.pool(t, ctx, "surya_app")
	db.Auditor = db.pool(t, ctx, "surya_auditor")
	t.Cleanup(func() {
		db.App.Close()
		db.Auditor.Close()
		db.Admin.Close()
		c, err := pgx.Connect(context.Background(), dsn)
		if err == nil {
			_, _ = c.Exec(context.Background(), `DROP DATABASE IF EXISTS `+name+` WITH (FORCE)`)
			_ = c.Close(context.Background())
		}
	})
	return db
}

// lockMigrations serialises migrations across concurrently running test packages: they alter
// roles, which are cluster-wide. root must be connected to the database of SURYA_TEST_PG_DSN,
// because an advisory lock holds within one database.
func lockMigrations(t testing.TB, ctx context.Context, root *pgx.Conn) func() {
	t.Helper()
	if _, err := root.Exec(ctx, `SELECT pg_advisory_lock(7419)`); err != nil {
		t.Fatal(err)
	}
	return func() { _, _ = root.Exec(context.Background(), `SELECT pg_advisory_unlock(7419)`) }
}

// LockMigrations is for a test that applies migrations itself. Call the result when done, and
// not before New has returned.
func LockMigrations(t testing.TB) func() {
	t.Helper()
	ctx := context.Background()
	root, err := pgx.Connect(ctx, os.Getenv("SURYA_TEST_PG_DSN"))
	if err != nil {
		t.Fatal(err)
	}
	unlock := lockMigrations(t, ctx, root)
	return func() {
		unlock()
		_ = root.Close(ctx)
	}
}

// ConnConfigAs returns a connection config for user on this database.
func (db *DB) ConnConfigAs(user string) *pgx.ConnConfig {
	cf := db.adminCf.Copy()
	if user != "" {
		cf.User = user
	}
	return cf
}

func (db *DB) pool(t testing.TB, ctx context.Context, user string) *pgxpool.Pool {
	t.Helper()
	pc, err := pgxpool.ParseConfig("")
	if err != nil {
		t.Fatal(err)
	}
	pc.ConnConfig = db.ConnConfigAs(user)
	pc.MaxConns = 4
	p, err := pgxpool.NewWithConfig(ctx, pc)
	if err != nil {
		t.Fatalf("testpg: pool %s: %v", user, err)
	}
	return p
}

// Seed creates a tenant with the given environments (name -> kind) as the admin and returns
// the tenant id and environment ids by name. They accept unregistered agents ('report');
// RequireRegistration closes one.
func (db *DB) Seed(t testing.TB, tenant string, envs map[string]string) (string, map[string]string) {
	t.Helper()
	ctx := context.Background()
	var tid string
	if err := db.Admin.QueryRow(ctx, `INSERT INTO surya.tenants (name) VALUES ($1) RETURNING id::text`,
		tenant).Scan(&tid); err != nil {
		t.Fatalf("seed tenant: %v", err)
	}
	ids := map[string]string{}
	for name, kind := range envs {
		var id string
		err := db.Admin.QueryRow(ctx, `INSERT INTO surya.environments (tenant_id, name, kind,
			requires_approval_for_write, agent_registration) VALUES ($1, $2, $3, true, 'report') RETURNING id::text`,
			tid, name, kind).Scan(&id)
		if err != nil {
			t.Fatalf("seed env: %v", err)
		}
		ids[name] = id
	}
	return tid, ids
}

// RequireRegistration makes env refuse callers without a registered agent.
func (db *DB) RequireRegistration(t testing.TB, env string) {
	t.Helper()
	if _, err := db.Admin.Exec(context.Background(), `UPDATE surya.environments SET agent_registration = 'required' WHERE id = $1`, env); err != nil {
		t.Fatalf("require registration: %v", err)
	}
}
