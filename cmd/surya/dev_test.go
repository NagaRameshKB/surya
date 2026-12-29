package main

import (
	"bytes"
	"context"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"testing"

	"github.com/NagaRameshKB/surya/internal/devmode"
	"github.com/NagaRameshKB/surya/internal/registry/signing"
	"github.com/NagaRameshKB/surya/internal/testpg"
)

func noEnv(string) string { return "" }

// devInitDir runs `surya dev init` into a fresh directory and returns it.
func devInitDir(t *testing.T) string {
	t.Helper()
	dir := filepath.Join(t.TempDir(), "q")
	var out, errOut bytes.Buffer
	if c := run(context.Background(), []string{"dev", "init", "--src", "../../deploy", "--out", dir}, &out, &errOut, noEnv); c != 0 {
		t.Fatalf("dev init: %d %s", c, errOut.String())
	}
	return dir
}

// Everything init writes is development material that production refuses: keys carry dev-,
// secrets dev:, certificates the development organisation, and the configs name dev keys.
func TestDevInitWritesOnlyDevelopmentMaterial(t *testing.T) {
	dir := devInitDir(t)
	sec, err := readSecrets(dir)
	if err != nil {
		t.Fatal(err)
	}
	for _, n := range []string{"SURYA_HALT_SEED", "SURYA_RELEASE_SEED"} {
		if _, err := signing.ParsePrivateKey(sec[n]); err == nil {
			t.Errorf("%s parses as a production key", n)
		}
	}
	for _, n := range []string{"SURYA_KEK", "SURYA_CACHE_KEY", "SURYA_A2A_CARD_KEY"} {
		if !strings.HasPrefix(sec[n], devmode.SecretPrefix) {
			t.Errorf("%s is not marked %q", n, devmode.SecretPrefix)
		}
	}
	certs, _ := filepath.Glob(filepath.Join(dir, "pki", "*", "tls.crt"))
	certs = append(certs, filepath.Join(dir, "pki", "ca.crt"), filepath.Join(dir, "config", "tls", "tls.crt"))
	if len(certs) < 9 {
		t.Fatalf("only %d certificates", len(certs))
	}
	if err := devmode.CheckCertFiles(false, certs...); err == nil {
		t.Error("production check accepted the quick-start certificates")
	}
	if err := devmode.CheckCertFiles(true, certs...); err != nil {
		t.Errorf("development check: %v", err)
	}
	for _, f := range []string{"gateway.yaml", "agentgw.yaml"} {
		raw, err := os.ReadFile(filepath.Join(dir, "config", f))
		if err != nil || bytes.Contains(raw, []byte("@")) && bytes.Contains(raw, []byte("_PUBLIC_KEY@")) || !bytes.Contains(raw, []byte(signing.DevPrefix)) {
			t.Errorf("%s: placeholders left or no development key (%v)", f, err)
		}
	}
	nats, _ := os.ReadFile(filepath.Join(dir, "config", "nats.conf"))
	if !bytes.Contains(nats, []byte(`user: "CN=surya-gw,O=`+devmode.Organization+`"`)) {
		t.Error("nats.conf does not map the development client subjects")
	}
	// compose.yaml mounts these relative to the quick-start dir; a missing one stops Temporal.
	for _, f := range []string{"setup-schema.sh", "create-namespace.sh", "dynamicconfig.yaml"} {
		want, _ := os.ReadFile(filepath.Join("../../deploy/compose/temporal", f))
		got, err := os.ReadFile(filepath.Join(dir, "temporal", f))
		if err != nil || len(want) == 0 || !bytes.Equal(got, want) {
			t.Errorf("temporal/%s not copied from deploy/compose: %v", f, err)
		}
	}
	// seed runs without capabilities and cannot create dex/ itself (CI's quick-start dir belongs
	// to the runner user), so init must.
	if st, err := os.Stat(filepath.Join(dir, "dex")); err != nil || !st.IsDir() {
		t.Errorf("init did not create dex/: %v", err)
	}
	if st, err := os.Stat(filepath.Join(dir, secretsDir)); err != nil || st.Mode().Perm() != 0o700 {
		t.Errorf("secrets dir: %v %v", st, err)
	}
	var out, errOut bytes.Buffer
	if c := run(context.Background(), []string{"dev", "init", "--src", "../../deploy", "--out", dir}, &out, &errOut, noEnv); c != 1 ||
		!strings.Contains(errOut.String(), "already initialised") {
		t.Fatalf("second init: %d %s", c, errOut.String())
	}
}

func TestDevEnvUsersClean(t *testing.T) {
	dir := devInitDir(t)
	ctx := context.Background()
	var out, errOut bytes.Buffer
	if c := run(ctx, []string{"dev", "env", "--dir", dir}, &out, &errOut, noEnv); c != 0 {
		t.Fatalf("env: %d %s", c, errOut.String())
	}
	for _, want := range []string{"export SURYA_KEK='dev:", "export SURYA_DB_DSN='host=postgres user=surya_app", "sslmode=verify-full"} {
		if !strings.Contains(out.String(), want) {
			t.Errorf("env output lacks %q", want)
		}
	}
	out.Reset()
	if c := run(ctx, []string{"dev", "users", "--dir", dir}, &out, &errOut, noEnv); c != 0 || strings.Count(out.String(), userDomain) != 4 {
		t.Fatalf("users: %d %q", c, out.String())
	}
	other := t.TempDir()
	if c := run(ctx, []string{"dev", "clean", "--dir", other}, &out, &errOut, noEnv); c != 1 {
		t.Fatalf("clean of a directory init did not write: %d", c)
	}
	if c := run(ctx, []string{"dev", "clean", "--dir", dir}, &out, &errOut, noEnv); c != 0 {
		t.Fatalf("clean: %d %s", c, errOut.String())
	}
	if left, _ := os.ReadDir(dir); len(left) != 0 {
		t.Fatalf("clean left %d entries", len(left))
	}
	for _, args := range [][]string{
		{"dev"},
		{"dev", "nope"},
		{"dev", "init"},
		{"dev", "env"},
		{"dev", "users", "--dir"},
		{"dev", "clean", "-x", "y"},
		{"dev", "seed", "--src", "x"},
		{"dev", "walkthrough"},
	} {
		if c := run(ctx, args, &out, &errOut, noEnv); c != 2 {
			t.Errorf("%v: %d, want usage error", args, c)
		}
	}
	for _, args := range [][]string{{"dev", "env", "--dir", dir}, {"dev", "users", "--dir", dir}} {
		if c := run(ctx, args, &out, &errOut, noEnv); c != 1 {
			t.Errorf("%v on an empty directory: %d", args, c)
		}
	}
	if c := run(ctx, []string{"dev", "init", "--src", other, "--out", filepath.Join(other, "q")}, &out, &errOut, noEnv); c != 1 {
		t.Errorf("init without templates: %d", c)
	}
}

// Seeding creates the quick-start tenant once, deploys the demo pack signed by the development
// release key, and writes Dex's config with password hashes only. A second run changes nothing.
func TestDevSeed(t *testing.T) {
	db := testpg.New(t)
	dir := devInitDir(t)
	dsn := func(user string) string {
		cf := db.ConnConfigAs(user)
		return fmt.Sprintf("host=%s port=%d user=%s dbname=%s sslmode=disable", cf.Host, cf.Port, cf.User, cf.Database)
	}
	env := func(k string) string {
		switch k {
		case AdminDSNEnv:
			return dsn("")
		case "SURYA_DB_DSN":
			return dsn("surya_app")
		}
		return ""
	}
	ctx := context.Background()
	unlock := sync.OnceFunc(testpg.LockRoles(t)) // seeding sets the app role's password, and roles are cluster-wide
	defer unlock()
	for i := range 2 {
		var out, errOut bytes.Buffer
		if c := run(ctx, []string{"dev", "seed", "--src", "../..", "--dir", dir}, &out, &errOut, env); c != 0 ||
			!strings.Contains(out.String(), "core-ops-demo") {
			t.Fatalf("seed %d: %d %s %s", i, c, out.String(), errOut.String())
		}
	}
	unlock()
	var tenants, bundles int
	if err := db.Admin.QueryRow(ctx, `SELECT (SELECT count(*) FROM surya.tenants WHERE name = 'quickstart'),
		(SELECT count(*) FROM surya.release_bundles)`).Scan(&tenants, &bundles); err != nil || tenants != 1 || bundles != 1 {
		t.Fatalf("tenants %d bundles %d (%v): want one of each after two seeds", tenants, bundles, err)
	}
	sec, _ := readSecrets(dir)
	dex, err := os.ReadFile(filepath.Join(dir, "dex", "config.yaml"))
	if err != nil {
		t.Fatal(err)
	}
	if bytes.Contains(dex, []byte(sec["QUICKSTART_PASSWORD_OPERATOR"])) || !bytes.Contains(dex, []byte(`"hash": "$2a$`)) ||
		!bytes.Contains(dex, []byte("surya:role:hitl_reviewer")) {
		t.Fatal("dex config holds a plaintext password, or lacks hashes or role groups")
	}
	for name, e := range map[string]func(string) string{
		"empty dir": env,
		"bad tls mode": func(k string) string {
			if k == "SURYA_POST_QUANTUM_TLS" {
				return "sometimes"
			}
			return env(k)
		},
	} {
		d := dir
		if name == "empty dir" {
			d = t.TempDir()
		}
		var out, errOut bytes.Buffer
		if c := run(ctx, []string{"dev", "seed", "--src", "../..", "--dir", d}, &out, &errOut, e); c != 1 {
			t.Errorf("seed with %s: %d", name, c)
		}
	}
	// The soak's second tenant: its own tenant, environment and pack, users with the suffix
	// "-2", and both environments naming the soak's secret backend.
	var out2, errOut2 bytes.Buffer
	if c := run(ctx, []string{"dev", "seed", "--src", "../..", "--dir", dir, "--tenants", "2", "--secret-backend", "demo-sts"},
		&out2, &errOut2, env); c != 0 || !strings.Contains(out2.String(), "tenant quickstart-2 ") {
		t.Fatalf("seed --tenants 2: %d %s %s", c, out2.String(), errOut2.String())
	}
	var envs, backends int
	if err := db.Admin.QueryRow(ctx, `SELECT count(*), count(*) FILTER (WHERE e.secret_backend = 'demo-sts')
		FROM surya.environments e JOIN surya.tenants t ON t.id = e.tenant_id WHERE t.name IN ('quickstart', 'quickstart-2')`).
		Scan(&envs, &backends); err != nil || envs != 2 || backends != 2 {
		t.Fatalf("environments %d with demo-sts %d (%v): want 2 and 2", envs, backends, err)
	}
	if dex, _ := os.ReadFile(filepath.Join(dir, "dex", "config.yaml")); !bytes.Contains(dex, []byte(`"username": "operator-2"`)) ||
		!bytes.Contains(dex, []byte(`"username": "operator"`)) {
		t.Fatal("dex config lacks the users of both tenants")
	}
	for _, args := range [][]string{{"--tenants", "3"}, {"--tenants", "0"}, {"--secret-backend", `x","policy_profile":"none`}} {
		var o, e bytes.Buffer
		if c := run(ctx, append([]string{"dev", "seed", "--src", "../..", "--dir", dir}, args...), &o, &e, env); c != 2 {
			t.Errorf("seed %v: %d", args, c)
		}
	}
	// A directory whose release seed is a production key is not a quick start: refused.
	prod, err := signing.GenerateKey(signing.HybridMLDSA65)
	if err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(dir, secretsDir, "SURYA_RELEASE_SEED"), []byte(prod.Seed()), 0o600); err != nil {
		t.Fatal(err)
	}
	var out, errOut bytes.Buffer
	if c := run(ctx, []string{"dev", "seed", "--src", "../..", "--dir", dir}, &out, &errOut, env); c != 1 ||
		!strings.Contains(errOut.String(), "not a development key") {
		t.Fatalf("seed with a production key: %d %s", c, errOut.String())
	}
}
