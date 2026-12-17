package main

import (
	"bytes"
	"context"
	"errors"
	"os"
	"path/filepath"
	"testing"
	"time"

	"github.com/NagaRameshKB/surya/internal/devmode"
)

// TestDevMaterialRefusedWithoutFlag: a development CA anywhere the gateway trusts certificates
// stops it before it connects to anything, unless it runs with -development.
func TestDevMaterialRefusedWithoutFlag(t *testing.T) {
	ca, err := devmode.NewCA(1)
	if err != nil {
		t.Fatal(err)
	}
	bundle := filepath.Join(t.TempDir(), "ca.crt")
	if err := os.WriteFile(bundle, ca.CertPEM, 0o600); err != nil {
		t.Fatal(err)
	}
	env := func(k string) string {
		return map[string]string{
			"SURYA_DB_DSN": "host=127.0.0.1 port=1 user=x dbname=x connect_timeout=1", "SSL_CERT_FILE": bundle,
		}[k]
	}
	cfg := agentConfig(t)
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	var stderr bytes.Buffer
	if err := run(ctx, []string{"-config", cfg}, env, &stderr); !errors.Is(err, devmode.ErrRefused) {
		t.Fatalf("development CA accepted without -development: %v", err)
	}
	stderr.Reset()
	if err := run(ctx, []string{"-config", cfg, "-development"}, env, &stderr); errors.Is(err, devmode.ErrRefused) {
		t.Fatalf("development CA refused with -development: %v", err)
	}
	if !bytes.Contains(stderr.Bytes(), []byte("DEVELOPMENT MODE")) {
		t.Errorf("development mode not announced: %s", stderr.String())
	}
}

func agentConfig(t *testing.T) string {
	t.Helper()
	raw, err := os.ReadFile("../../deploy/agentgw/agentgw.example.yaml")
	if err != nil {
		t.Fatal(err)
	}
	p := filepath.Join(t.TempDir(), "agentgw.yaml")
	if err := os.WriteFile(p, raw, 0o600); err != nil {
		t.Fatal(err)
	}
	return p
}
