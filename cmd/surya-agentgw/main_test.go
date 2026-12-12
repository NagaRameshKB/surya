package main

import (
	"bytes"
	"context"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func TestRunConfigErrors(t *testing.T) {
	var stderr bytes.Buffer
	ctx := context.Background()
	if err := run(ctx, []string{"-nope"}, os.Getenv, &stderr); err == nil {
		t.Error("bad flag")
	}
	if err := run(ctx, []string{"-config", "/nonexistent.yaml"}, os.Getenv, &stderr); err == nil {
		t.Error("missing config")
	}
	raw, err := os.ReadFile("../../deploy/agentgw/agentgw.example.yaml")
	if err != nil {
		t.Fatal(err)
	}
	p := filepath.Join(t.TempDir(), "agentgw.yaml")
	_ = os.WriteFile(p, raw, 0o600)
	if err := run(ctx, []string{"-config", p}, func(string) string { return "" }, &stderr); err == nil ||
		!strings.Contains(err.Error(), "SURYA_DB_DSN") {
		t.Errorf("unset dsn: %v", err)
	}
	if err := run(ctx, []string{"-config", p}, func(k string) string { return "::bad dsn::" }, &stderr); err == nil {
		t.Error("bad dsn accepted")
	}
}
