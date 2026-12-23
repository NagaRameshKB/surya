package main

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"flag"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"strings"

	"github.com/jackc/pgx/v5"
	"golang.org/x/crypto/bcrypt"

	"github.com/NagaRameshKB/surya/internal/authz"
	"github.com/NagaRameshKB/surya/internal/envmgr"
	"github.com/NagaRameshKB/surya/internal/registry/prompts"
	"github.com/NagaRameshKB/surya/internal/registry/signing"
	"github.com/NagaRameshKB/surya/internal/registry/tools"
	"github.com/NagaRameshKB/surya/internal/release"
	"github.com/NagaRameshKB/surya/internal/release/bundle"
	"github.com/NagaRameshKB/surya/internal/tenancy"
	"github.com/NagaRameshKB/surya/internal/tlspolicy"
)

const (
	tenantName  = "quickstart"
	seedEnv     = "dev"
	demoMCP     = "https://mcp.demo-ops.internal"
	packPath    = "domain-packs/core-ops-demo"
	extraPath   = "deploy/quickstart/pack-extra"
	consoleURL  = "https://localhost:8444"
	dexIssuer   = "https://dex.localhost:5556/dex"
	userDomain  = "@quickstart.localhost"
	groupPrefix = "surya:"
)

// seedUsers are the quick start's Dex users and their SURYA roles (authz.rego).
var seedUsers = []struct{ name, role string }{
	{"operator", "operator"}, {"approver", "hitl_reviewer"}, {"admin", "tenant_admin"},
}

// devSeed creates the quick-start tenant, loads core-ops-demo signed with the development
// release key (release.SeedDevelopment) and writes the Dex configuration for its users.
//
//	surya dev seed --src <repo> --dir <quick-start dir>     (SURYA_ADMIN_DSN, SURYA_DB_DSN)
func devSeed(ctx context.Context, args []string, out, errOut io.Writer, env func(string) string) int {
	fs := flag.NewFlagSet("surya dev seed", flag.ContinueOnError)
	fs.SetOutput(errOut)
	src := fs.String("src", "", "repository checkout")
	dir := fs.String("dir", "", "quick-start directory (surya dev init --out)")
	if err := fs.Parse(args); err != nil || *src == "" || *dir == "" || env(AdminDSNEnv) == "" || env("SURYA_DB_DSN") == "" {
		fmt.Fprintln(errOut, "usage: surya dev seed --src <repo> --dir <dir>   (SURYA_ADMIN_DSN and SURYA_DB_DSN set)")
		return 2
	}
	if err := seed(ctx, filepath.Clean(*src), filepath.Clean(*dir), env, out); err != nil {
		fmt.Fprintln(errOut, "dev seed:", err)
		return 1
	}
	return 0
}

func seed(ctx context.Context, src, dir string, env func(string) string, out io.Writer) error {
	sec, err := readSecrets(dir)
	if err != nil {
		return err
	}
	rel, err := signing.Parser{AllowDevelopment: true}.PrivateKey(sec["SURYA_RELEASE_SEED"])
	if err != nil || !rel.Dev() {
		return errors.New("SURYA_RELEASE_SEED is not a development key: seed works only on a quick-start directory")
	}
	tid, envID, err := seedTenant(ctx, env, sec["SURYA_APP_PASSWORD"])
	if err != nil {
		return err
	}
	mode, err := tlspolicy.FromEnv(env)
	if err != nil {
		return err
	}
	pool, err := mode.Pool(ctx, env("SURYA_DB_DSN"))
	if err != nil {
		return err
	}
	defer pool.Close()
	az, err := authz.New(ctx)
	if err != nil {
		return err
	}
	admin := tenancy.WithPrincipal(ctx, tenancy.Principal{
		Issuer: "surya://quickstart", Subject: "seed", TenantID: tid, EnvironmentID: envID, EnvKind: "dev",
		Roles: []string{"tenant_admin"},
	})
	doc := `{"apiVersion":"surya.dev/v1","kind":"Environment","name":"` + seedEnv +
		`","environment_kind":"dev","mcp_endpoints":["` + demoMCP + `"],` +
		`"budget":{"monthly_limit_micro_usd":10000000,"per_run_limit_micro_usd":1000000}}`
	if _, _, err := (&envmgr.Manager{DB: pool, Authz: az}).Apply(admin, []byte(doc)); err != nil {
		return fmt.Errorf("environment: %w", err)
	}
	raw, err := seedBundle(src)
	if err != nil {
		return err
	}
	ring := signing.Keyring{releaseKeyID: rel.Public()}
	svc := &release.Service{
		DB: pool, Tools: &tools.Registry{DB: pool, Keys: ring}, Prompts: &prompts.Registry{DB: pool, Keys: ring},
		Trusted: ring, KeyID: releaseKeyID, Key: rel,
	}
	acc, err := svc.SeedDevelopment(ctx, tid, envID, raw)
	if err != nil {
		return err
	}
	if err := writeDex(dir, tid, envID, sec); err != nil {
		return err
	}
	fmt.Fprintf(out, "tenant %s %s, environment %s %s\npack %s %s deployed\n", tenantName, tid, seedEnv, envID, acc.Pack, acc.Digest)
	return nil
}

// seedTenant creates the tenant and its environment once, and sets the app role's password
// (the migration creates surya_app without one; docs/runbooks/install.md, step 2).
func seedTenant(ctx context.Context, env func(string) string, appPassword string) (string, string, error) {
	conn, err := connect(ctx, env, env(AdminDSNEnv))
	if err != nil {
		return "", "", err
	}
	defer conn.Close(ctx)
	if _, err := conn.Exec(ctx, `ALTER ROLE surya_app PASSWORD `+quoteLiteral(appPassword)); err != nil {
		return "", "", err
	}
	var tid, envID string
	err = conn.QueryRow(ctx, `SELECT t.id::text, e.id::text FROM surya.tenants t JOIN surya.environments e
		ON e.tenant_id = t.id AND e.name = $2 WHERE t.name = $1`, tenantName, seedEnv).Scan(&tid, &envID)
	if err == nil || !errors.Is(err, pgx.ErrNoRows) {
		return tid, envID, err
	}
	err = pgx.BeginFunc(ctx, conn, func(tx pgx.Tx) error {
		if err := tx.QueryRow(ctx, `INSERT INTO surya.tenants (name) VALUES ($1) RETURNING id::text`, tenantName).Scan(&tid); err != nil {
			return err
		}
		return tx.QueryRow(ctx, `INSERT INTO surya.environments (tenant_id, name, kind, requires_approval_for_write,
			agent_registration) VALUES ($1, $2, 'dev', false, 'report') RETURNING id::text`, tid, seedEnv).Scan(&envID)
	})
	return tid, envID, err
}

// quoteLiteral quotes a generated password for ALTER ROLE (no parameters in utility statements).
func quoteLiteral(s string) string { return "'" + strings.ReplaceAll(s, "'", "''") + "'" }

// seedBundle is core-ops-demo plus the quick start's extractor prompt (pack-extra), as one
// canonical bundle whose commit is derived from its content.
func seedBundle(src string) ([]byte, error) {
	root := os.DirFS(src)
	files, err := bundle.FromRepo(root, packPath)
	if err != nil {
		return nil, err
	}
	extra, err := bundle.FromRepo(root, extraPath)
	if err != nil {
		return nil, err
	}
	for p, c := range extra {
		if p != "CODEOWNERS" {
			files[p] = c
		}
	}
	manifest := string(files["pack.yaml"])
	const anchor = "  - agents/triage.yaml\n"
	if !strings.Contains(manifest, anchor) {
		return nil, errors.New("pack.yaml: cannot add the extractor agent")
	}
	files["pack.yaml"] = []byte(strings.Replace(manifest, anchor, anchor+"  - agents/surya-quarantine.yaml\n", 1))
	h := sha256.New()
	for _, p := range sortedFiles(files) {
		h.Write([]byte(p + "\x00"))
		h.Write(files[p])
	}
	commit := hex.EncodeToString(h.Sum(nil))[:40]
	b, err := bundle.New(release.SeedBinding.RepositoryID, release.SeedBinding.Repository, commit, ".", files)
	if err != nil {
		return nil, err
	}
	return b.Encode()
}

// writeDex writes the Dex configuration (JSON is YAML): its TLS listener, the console and the
// two gateway audiences, and the three users with their SURYA scope as groups.
func writeDex(dir, tid, envID string, sec map[string]string) error {
	var users []map[string]any
	for _, u := range seedUsers {
		hash, err := bcrypt.GenerateFromPassword([]byte(sec["QUICKSTART_PASSWORD_"+strings.ToUpper(u.name)]), 10)
		if err != nil {
			return err
		}
		users = append(users, map[string]any{
			"email": u.name + userDomain, "username": u.name, "hash": string(hash), "userID": u.name,
			"groups": []string{groupPrefix + "tenant:" + tid, groupPrefix + "env:" + envID, groupPrefix + "env-kind:dev", groupPrefix + "role:" + u.role},
		})
	}
	peers := []string{"surya-console", "surya-quickstart-cli"}
	cfg := map[string]any{
		"issuer":  dexIssuer,
		"storage": map[string]any{"type": "memory"},
		"web": map[string]any{
			"https": "0.0.0.0:5556", "tlsCert": "/etc/dex/tls/tls.crt", "tlsKey": "/etc/dex/tls/tls.key",
			"tlsMinVersion": "1.3", "allowedOrigins": []string{consoleURL},
		},
		"oauth2": map[string]any{
			"skipApprovalScreen": true, "passwordConnector": "local",
			"grantTypes": []string{"authorization_code", "refresh_token", "password"},
		},
		"expiry":           map[string]any{"idTokens": "1h"},
		"enablePasswordDB": true,
		"staticPasswords":  users,
		"staticClients": []map[string]any{
			{"id": "surya-console", "name": "SURYA console", "public": true, "redirectURIs": []string{consoleURL + "/console/callback"}},
			{"id": "surya-agentgw", "name": "surya-agentgw", "secret": sec["DEX_CLIENT_SECRET"], "trustedPeers": peers},
			{"id": "surya-gw", "name": "surya-gw", "secret": sec["DEX_CLIENT_SECRET"], "trustedPeers": peers},
			{"id": "surya-quickstart-cli", "name": "quick-start walkthrough", "secret": sec["DEX_CLIENT_SECRET"]},
		},
	}
	raw, err := json.MarshalIndent(cfg, "", "  ")
	if err != nil {
		return err
	}
	w := &writer{root: dir}
	w.file("dex/config.yaml", raw, 0o600, uidDex)
	return w.err
}

// readSecrets loads secrets/<NAME> for every generated secret.
func readSecrets(dir string) (map[string]string, error) {
	sec := map[string]string{}
	for _, n := range devSecrets {
		raw, err := os.ReadFile(filepath.Join(dir, secretsDir, n)) // #nosec G304 G703 -- operator-named quick-start dir, fixed names
		if err != nil {
			return nil, fmt.Errorf("not a quick-start directory (%w)", err)
		}
		sec[n] = strings.TrimSpace(string(raw))
	}
	return sec, nil
}
