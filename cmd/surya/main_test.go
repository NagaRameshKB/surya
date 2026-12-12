package main

import (
	"bytes"
	"context"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/jackc/pgx/v5"

	"github.com/NagaRameshKB/surya/internal/audit"
	"github.com/NagaRameshKB/surya/internal/tenancy"
	"github.com/NagaRameshKB/surya/internal/testpg"
)

func TestAuditVerifyAndExport(t *testing.T) {
	db := testpg.New(t)
	tid, envs := db.Seed(t, "acme", map[string]string{"dev": "dev"})
	ctx := tenancy.WithPrincipal(context.Background(), tenancy.Principal{
		Issuer:  "https://idp",
		Subject: "alice", TenantID: tid, EnvironmentID: envs["dev"], EnvKind: "dev",
	})
	for i := 0; i < 3; i++ {
		_ = tenancy.WithTx(ctx, db.App, func(tx pgx.Tx) error {
			_, err := audit.Append(ctx, tx, audit.Event{Type: "cli.test", Payload: map[string]any{"i": i}})
			return err
		})
	}
	cf := db.ConnConfigAs("surya_auditor")
	dsn := fmt.Sprintf("host=%s port=%d user=%s dbname=%s sslmode=disable", cf.Host, cf.Port, cf.User, cf.Database)
	env := func(k string) string {
		if k == "SURYA_AUDIT_DSN" {
			return dsn
		}
		return ""
	}
	exec := func(args ...string) (int, string, string) {
		var o, e bytes.Buffer
		code := run(context.Background(), args, &o, &e, env)
		return code, o.String(), e.String()
	}
	code, out, _ := exec("audit", "verify", "--tenant", tid)
	if code != 0 || !strings.HasPrefix(out, "OK 3 records; head 3:") {
		_, _, e := exec("audit", "verify", "--tenant", tid)
		t.Fatalf("verify db: %d %q %s", code, out, e)
	}
	head := strings.TrimSpace(strings.TrimPrefix(out, "OK 3 records; head "))
	code, export, _ := exec("audit", "export", "--tenant", tid)
	if code != 0 || strings.Count(export, "\n") != 3 {
		t.Fatalf("export: %d %q", code, export)
	}
	dir := t.TempDir()
	good := filepath.Join(dir, "good.jsonl")
	_ = os.WriteFile(good, []byte(export), 0o600)
	if code, out, _ := exec("audit", "verify", "--tenant", tid, "--expect-head", head, "--file", good); code != 0 {
		t.Fatalf("verify file: %d %s", code, out)
	}
	lines := strings.SplitAfter(export, "\n")
	bad := filepath.Join(dir, "bad.jsonl")
	_ = os.WriteFile(bad, []byte(lines[0]+lines[1]), 0o600) // tail truncated
	if code, _, e := exec("audit", "verify", "--tenant", tid, "--expect-head", head, "--file", bad); code != 3 || !strings.Contains(e, "truncated") {
		t.Fatalf("truncated export must exit 3: %d %s", code, e)
	}
	_ = os.WriteFile(bad, []byte(strings.Replace(export, `"i\":1`, `"i\":7`, 1)), 0o600)
	if code, _, _ := exec("audit", "verify", "--tenant", tid, "--file", bad); code != 3 {
		t.Fatalf("edited export must exit 3: %d", code)
	}
	_ = os.WriteFile(bad, []byte("{not json\n"), 0o600)
	if code, _, _ := exec("audit", "verify", "--tenant", tid, "--file", bad); code != 3 {
		t.Fatal("garbage export must exit 3")
	}
	for _, args := range [][]string{
		{},
		{"audit"},
		{"audit", "delete"},
		{"audit", "verify"},
		{"audit", "verify", "--tenant", tid, "--expect-head", "nope"},
	} {
		if code, _, _ := exec(args...); code != 2 {
			t.Errorf("%v: want usage exit 2, got %d", args, code)
		}
	}
	if code, _, _ := exec("audit", "verify", "--tenant", tid, "--file", filepath.Join(dir, "missing")); code != 1 {
		t.Error("missing file must exit 1")
	}
	if code := run(context.Background(), []string{"audit", "verify", "--tenant", tid}, &bytes.Buffer{}, &bytes.Buffer{},
		func(string) string { return "" }); code != 2 {
		t.Error("missing DSN must exit 2")
	}
	if code := run(context.Background(), []string{"audit", "export", "--tenant", tid}, &bytes.Buffer{}, &bytes.Buffer{},
		func(string) string { return "host=127.0.0.1 port=1 user=x sslmode=disable connect_timeout=1" }); code != 1 {
		t.Error("unreachable DB must exit 1")
	}
}
