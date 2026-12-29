// Package testpg provisions a throw-away, fully migrated PostgreSQL database for tests.
// The administrative DSN comes from SURYA_TEST_PG_DSN (keyword/value or URL form, no password
// in the repository). Without it, tests that need a database are skipped and the coverage
// gate fails, so `make` always provides one (scripts/pg-test.sh or the CI service).
package testpg

import (
	"context"
	"crypto/rand"
	"encoding/hex"
	"io/fs"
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
	Migrate(t, mig, migrations.FS)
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

// roleLock is the advisory lock key held, in the DSN's own database, while a test migrates.
const roleLock = 7419

// Migrate applies fsys to conn's database. Roles are cluster-wide, so the migrations that alter
// them fail with "tuple concurrently updated" when two databases run them at once; the lock
// serialises them across test packages. Advisory locks are per database, so it is always taken
// in the DSN's database, never in the one being migrated. Tests that migrate a database of
// their own must use this, not dbmigrate.Apply.
func Migrate(t testing.TB, conn *pgx.Conn, fsys fs.FS) {
	t.Helper()
	ctx, cancel := context.WithTimeout(context.Background(), 60*time.Second)
	defer cancel()
	defer LockRoles(t)()
	if _, err := dbmigrate.Apply(ctx, conn, fsys); err != nil {
		t.Fatalf("testpg: migrate: %v", err)
	}
}

// LockRoles keeps every other test package from altering the cluster's roles until the returned
// function runs. A test whose code alters a role itself holds it for that long.
func LockRoles(t testing.TB) (unlock func()) {
	t.Helper()
	ctx, cancel := context.WithTimeout(context.Background(), 60*time.Second)
	defer cancel()
	lock, err := pgx.Connect(ctx, os.Getenv("SURYA_TEST_PG_DSN"))
	if err != nil {
		t.Fatalf("testpg: connect for the role lock: %v", err)
	}
	unlock = func() { _ = lock.Close(context.Background()) } // ends the session, releasing the lock
	if _, err := lock.Exec(ctx, `SELECT pg_advisory_lock($1)`, roleLock); err != nil {
		unlock()
		t.Fatalf("testpg: role lock: %v", err)
	}
	return unlock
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

// SeedBundle stores an empty release bundle of tenant under digest, for rows that point at one.
func (db *DB) SeedBundle(t testing.TB, tenant, env, digest string) {
	t.Helper()
	if _, err := db.Admin.Exec(context.Background(), `WITH b AS (INSERT INTO surya.github_bindings (tenant_id, id,
		repository_id, repository, branch, workflow, webhook_secret_env, deploy_env, created_by)
		VALUES ($1::uuid, gen_random_uuid(), 1, 'a/b', 'main', '.github/workflows/r.yaml', 'SURYA_X', $2::uuid, 'x') RETURNING id)
		INSERT INTO surya.release_bundles (tenant_id, digest, binding_id, commit_sha, pack_name, pack_version, content,
		key_id, signature, submitted_by) SELECT $1::uuid, $3::text, b.id, repeat('c', 40), 'p', '1', '{}', 'k',
		decode(repeat('00', 64), 'hex'), 'x' FROM b`, tenant, env, digest); err != nil {
		t.Fatalf("seed bundle: %v", err)
	}
}
