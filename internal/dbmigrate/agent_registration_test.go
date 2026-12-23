package dbmigrate_test

import (
	"context"
	"io/fs"
	"testing"
	"testing/fstest"

	"github.com/jackc/pgx/v5"

	"github.com/NagaRameshKB/surya/internal/dbmigrate"
	"github.com/NagaRameshKB/surya/internal/testpg"
	"github.com/NagaRameshKB/surya/migrations"
)

// TestAgentRegistrationBackfill upgrades a database that already has releases: the latest
// release of each environment becomes current for its pack, its tools and deployments get their
// pack, names go to the repository that used them first, and row security is back in force.
func TestAgentRegistrationBackfill(t *testing.T) {
	db := testpg.New(t)
	ctx := context.Background()
	if _, err := db.Admin.Exec(ctx, `CREATE DATABASE `+db.Name+`_old`); err != nil {
		t.Fatal(err)
	}
	cf := db.ConnConfigAs("")
	cf.Database = db.Name + "_old"
	conn, err := pgx.ConnectConfig(ctx, cf)
	if err != nil {
		t.Fatal(err)
	}
	defer func() {
		_ = conn.Close(ctx)
		_, _ = db.Admin.Exec(ctx, `DROP DATABASE `+db.Name+`_old WITH (FORCE)`)
	}()
	defer testpg.LockMigrations(t)()
	before := fstest.MapFS{}
	names, err := fs.Glob(migrations.FS, "*.sql")
	if err != nil {
		t.Fatal(err)
	}
	for _, n := range names {
		if n < "0017" {
			raw, err := fs.ReadFile(migrations.FS, n)
			if err != nil {
				t.Fatal(err)
			}
			before[n] = &fstest.MapFile{Data: raw}
		}
	}
	if _, err := dbmigrate.Apply(ctx, conn, before); err != nil {
		t.Fatal(err)
	}
	if _, err := conn.Exec(ctx, oldInstall); err != nil {
		t.Fatal(err)
	}
	if _, err := dbmigrate.Apply(ctx, conn, migrations.FS); err != nil {
		t.Fatal(err)
	}
	for what, c := range map[string]struct{ sql, want string }{
		"current release": {`SELECT string_agg(c.pack_name || ' ' || h.action, ',') FROM surya.release_current c
			JOIN surya.release_history h ON h.id = c.release_id`, "new-pack promote"},
		"deployments": {`SELECT string_agg(agent || ' ' || coalesce(pack_name, '-'), ',' ORDER BY agent) FROM surya.agent_deployments`, "byhand -,triage new-pack"},
		"tools":       {`SELECT string_agg(name || ' ' || coalesce(pack_name, '-'), ',' ORDER BY name) FROM surya.tool_registry`, "s/live new-pack,s/old -"},
		"names": {
			`SELECT string_agg(kind || ' ' || name || ' ' || repository_id, ',' ORDER BY kind, name) FROM surya.release_names`,
			"agent triage 2,pack new-pack 2,pack old-pack 1",
		},
		"existing environments stay open, new ones do not": {`SELECT string_agg(agent_registration, ',') || ' ' ||
			(SELECT column_default FROM information_schema.columns WHERE table_schema = 'surya' AND column_name = 'agent_registration')
			FROM surya.environments`, "report 'required'::text"},
		"tables without forced row security": {`SELECT coalesce(string_agg(relname, ','), '') FROM pg_class
			WHERE relnamespace = 'surya'::regnamespace AND relkind = 'r' AND NOT (relrowsecurity AND relforcerowsecurity)`, ""},
	} {
		var got string
		if err := conn.QueryRow(ctx, c.sql).Scan(&got); err != nil || got != c.want {
			t.Errorf("%s: got %q, want %q (%v)", what, got, c.want, err)
		}
	}
}

// oldInstall has two repositories; the second one's pack replaced the first one's.
const oldInstall = `
INSERT INTO surya.tenants (id, name) VALUES ('10000000-0000-4000-8000-000000000001', 'acme');
INSERT INTO surya.environments (tenant_id, id, name, kind, requires_approval_for_write)
  VALUES ('10000000-0000-4000-8000-000000000001', '20000000-0000-4000-8000-000000000001', 'dev', 'dev', false);
INSERT INTO surya.github_bindings (tenant_id, id, repository_id, repository, branch, workflow, webhook_secret_env, deploy_env, created_by)
  SELECT t.id, ('30000000-0000-4000-8000-00000000000' || n)::uuid, n, 'acme/r' || n, 'main', '.github/workflows/r.yaml', 'SURYA_X', e.id, 'x'
  FROM surya.tenants t, surya.environments e, generate_series(1, 2) n;
INSERT INTO surya.release_bundles (tenant_id, digest, binding_id, commit_sha, pack_name, pack_version, content, key_id, signature, submitted_by, created_at)
  SELECT tenant_id, 'sha256:' || repeat(repository_id::text, 64), id, repeat(repository_id::text, 40),
    CASE repository_id WHEN 1 THEN 'old-pack' ELSE 'new-pack' END, '1.0.0', '{}', 'k', decode(repeat('00', 64), 'hex'), 'x', now() + repository_id * interval '1 s'
  FROM surya.github_bindings;
INSERT INTO surya.release_history (tenant_id, environment_id, digest, commit_sha, action, actor, released_at)
  SELECT b.tenant_id, e.id, b.digest, b.commit_sha, CASE b.pack_name WHEN 'old-pack' THEN 'deploy' ELSE 'promote' END, 'x', b.created_at
  FROM surya.release_bundles b, surya.environments e;
INSERT INTO surya.agent_deployments (tenant_id, environment_id, agent, commit_sha, bundle_digest, prompt_sha256)
  SELECT tenant_id, id, a.agent, repeat('2', 40), 'sha256:' || repeat(a.d, 64), repeat('0', 64)
  FROM surya.environments, (VALUES ('triage', '2'), ('byhand', '9')) a(agent, d);
INSERT INTO surya.tool_registry (tenant_id, environment_id, name, server_url, access_mode, destructive, requires_hitl,
  schema_sha256, manifest, digest, key_id, signature, status)
  SELECT tenant_id, id, x.name, 'https://s.example', 'read', false, false, repeat('0', 64), '{}', repeat('0', 64), 'k', decode(repeat('00', 64), 'hex'), x.status
  FROM surya.environments, (VALUES ('s/live', 'active'), ('s/old', 'quarantined')) x(name, status);
`
