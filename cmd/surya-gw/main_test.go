package main

import (
	"bytes"
	"context"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

func writeConfig(t *testing.T, issuer string) string {
	t.Helper()
	raw, err := os.ReadFile("../../deploy/gateway/gateway.example.yaml")
	if err != nil {
		t.Fatal(err)
	}
	s := strings.Replace(string(raw), "https://keycloak.surya.svc/realms/surya", issuer, 1)
	p := filepath.Join(t.TempDir(), "gw.yaml")
	if err := os.WriteFile(p, []byte(s), 0o600); err != nil {
		t.Fatal(err)
	}
	return p
}

func TestRunFailsClosed(t *testing.T) {
	var stderr bytes.Buffer
	ctx := context.Background()
	noenv := func(string) string { return "" }
	if err := run(ctx, []string{"-bogus"}, noenv, &stderr); err == nil {
		t.Error("unknown flag accepted")
	}
	if err := run(ctx, []string{"-config", "/nonexistent"}, noenv, &stderr); err == nil {
		t.Error("missing config accepted")
	}
	cfg := writeConfig(t, "https://127.0.0.1:1/realms/x")
	if err := run(ctx, []string{"-config", cfg}, noenv, &stderr); err == nil || !strings.Contains(err.Error(), "SURYA_GW_DATABASE_DSN") {
		t.Errorf("missing DSN: %v", err)
	}
	env := func(k string) string {
		if k == "SURYA_GW_DATABASE_DSN" {
			return "host=127.0.0.1 port=1 user=x dbname=x connect_timeout=1"
		}
		return ""
	}
	tctx, cancel := context.WithTimeout(ctx, 5*time.Second)
	defer cancel()
	if err := run(tctx, []string{"-config", cfg}, env, &stderr); err == nil {
		t.Error("unreachable issuer accepted")
	}
	if err := run(tctx, []string{"-config", cfg}, func(k string) string {
		if k == "SURYA_GW_DATABASE_DSN" {
			return "::not a dsn::"
		}
		return ""
	}, &stderr); err == nil {
		t.Error("malformed DSN accepted")
	}
}

func TestRunRequiredPostQuantumTLS(t *testing.T) {
	raw, err := os.ReadFile(writeConfig(t, "https://127.0.0.1:1/realms/x"))
	if err != nil {
		t.Fatal(err)
	}
	p := filepath.Join(t.TempDir(), "gw.yaml")
	if err := os.WriteFile(p, []byte(strings.Replace(string(raw), "post_quantum_tls: preferred", "post_quantum_tls: required", 1)), 0o600); err != nil {
		t.Fatal(err)
	}
	env := func(k string) string {
		if k == "SURYA_GW_DATABASE_DSN" {
			return "host=db.example user=x sslmode=disable"
		}
		return ""
	}
	var stderr bytes.Buffer
	// The example listens on :8080 without a tls block: required mode refuses to start.
	if err := run(context.Background(), []string{"-config", p}, env, &stderr); err == nil || !strings.Contains(err.Error(), "tls block") {
		t.Errorf("plaintext listener under required: %v", err)
	}
}

func TestRunDatabasePostQuantumTLS(t *testing.T) {
	raw, err := os.ReadFile(writeConfig(t, "https://127.0.0.1:1/realms/x"))
	if err != nil {
		t.Fatal(err)
	}
	env := func(k string) string {
		if k == "SURYA_GW_DATABASE_DSN" {
			return "host=db.example user=x sslmode=disable"
		}
		return ""
	}
	for _, c := range []struct{ global, db, want string }{
		// The database link alone is required: a plaintext DSN to a remote host is refused.
		{"preferred", "required", "sslmode=verify-full"},
		// A link may not loosen the process policy.
		{"required", "preferred", "cannot be"},
	} {
		y := strings.Replace(string(raw), "post_quantum_tls: preferred",
			"post_quantum_tls: "+c.global+"\ndatabase_post_quantum_tls: "+c.db, 1)
		if c.global == "required" {
			y = strings.Replace(y, `listen: ":8080"`, `listen: "127.0.0.1:8080"`, 1)
		}
		p := filepath.Join(t.TempDir(), "gw.yaml")
		if err := os.WriteFile(p, []byte(y), 0o600); err != nil {
			t.Fatal(err)
		}
		var stderr bytes.Buffer
		if err := run(context.Background(), []string{"-config", p}, env, &stderr); err == nil || !strings.Contains(err.Error(), c.want) {
			t.Errorf("global %s, database %s: %v (want %q)", c.global, c.db, err, c.want)
		}
	}
}
