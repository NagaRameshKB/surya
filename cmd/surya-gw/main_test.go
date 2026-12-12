package main

import (
	"bytes"
	"context"
	"errors"
	"log/slog"
	"net"
	"net/http"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/NagaRameshKB/surya/internal/llmgw/gwconfig"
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

func TestServeShutsDownGracefully(t *testing.T) {
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	addr := ln.Addr().String()
	_ = ln.Close()
	srv := gwconfig.Server(addr, http.NotFoundHandler())
	ctx, cancel := context.WithCancel(context.Background())
	done := make(chan error, 1)
	go func() { done <- serve(ctx, srv, gwconfig.Config{}, slog.New(slog.DiscardHandler)) }()
	for range 50 {
		if resp, err := http.Get("http://" + addr + "/"); err == nil {
			_ = resp.Body.Close()
			break
		}
		time.Sleep(20 * time.Millisecond)
	}
	cancel()
	if err := <-done; err != nil {
		t.Fatalf("shutdown: %v", err)
	}
	busy := gwconfig.Server(addr, http.NotFoundHandler())
	ln2, _ := net.Listen("tcp", addr) // occupy the port
	defer func() { _ = ln2.Close() }()
	if err := serve(context.Background(), busy, gwconfig.Config{}, slog.New(slog.DiscardHandler)); err == nil || errors.Is(err, http.ErrServerClosed) {
		t.Fatalf("listen error not returned: %v", err)
	}
	var c gwconfig.Config
	c.TLS = &struct {
		CertFile string `json:"cert_file"`
		KeyFile  string `json:"key_file"`
	}{"/nonexistent.crt", "/nonexistent.key"}
	if err := serve(context.Background(), gwconfig.Server("127.0.0.1:0", http.NotFoundHandler()), c, slog.New(slog.DiscardHandler)); err == nil {
		t.Fatal("missing TLS files accepted")
	}
}
