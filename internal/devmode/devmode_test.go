package devmode

import (
	"bytes"
	"crypto/x509"
	"encoding/pem"
	"errors"
	"log/slog"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func write(t *testing.T, dir, name string, data []byte) string {
	t.Helper()
	p := filepath.Join(dir, name)
	if err := os.WriteFile(p, data, 0o600); err != nil {
		t.Fatal(err)
	}
	return p
}

func TestSecret(t *testing.T) {
	if v, err := Secret("SURYA_KEK", "abc", false); err != nil || v != "abc" {
		t.Fatalf("production value: %q %v", v, err)
	}
	if _, err := Secret("SURYA_KEK", "dev:abc", false); !errors.Is(err, ErrRefused) || !strings.Contains(err.Error(), "SURYA_KEK") {
		t.Fatalf("development value accepted without the flag: %v", err)
	}
	if v, err := Secret("SURYA_KEK", "dev:abc", true); err != nil || v != "abc" {
		t.Fatalf("development value with the flag: %q %v", v, err)
	}
}

func TestDevCertificateRefusedWithoutFlag(t *testing.T) {
	ca, err := NewCA(1)
	if err != nil {
		t.Fatal(err)
	}
	srv, err := ca.Issue("surya-agentgw", []string{"localhost", "surya-agentgw"}, false, 1)
	if err != nil {
		t.Fatal(err)
	}
	cli, err := ca.Issue("surya-gw", nil, true, 1)
	if err != nil {
		t.Fatal(err)
	}
	dir := t.TempDir()
	caFile := write(t, dir, "ca.crt", ca.CertPEM)
	// A bundle with a production root first and the development CA second.
	prod := selfSigned(t)
	bundle := write(t, dir, "bundle.crt", append(prod, ca.CertPEM...))
	leaf := write(t, dir, "tls.crt", srv.CertPEM)
	client := write(t, dir, "client.crt", cli.CertPEM)
	key := write(t, dir, "tls.key", srv.KeyPEM)
	for _, f := range []string{caFile, bundle, leaf, client} {
		if err := CheckCertFiles(false, "", filepath.Join(dir, "missing"), key, f); !errors.Is(err, ErrRefused) {
			t.Errorf("%s accepted without the flag: %v", filepath.Base(f), err)
		}
		if err := CheckCertFiles(true, f); err != nil {
			t.Errorf("%s refused with the flag: %v", filepath.Base(f), err)
		}
	}
	if err := CheckCertFiles(false, write(t, dir, "prod.crt", prod), key, ""); err != nil {
		t.Errorf("production certificate refused: %v", err)
	}
	if err := CheckCertFiles(false, dir); err == nil {
		t.Error("unreadable path (a directory) passed")
	}
	// Preflight covers the CA bundle and the DSN's root certificate too.
	env := func(k string) string { return map[string]string{"SSL_CERT_FILE": bundle}[k] }
	log := slog.New(slog.DiscardHandler)
	if err := Preflight(false, log, "surya-gw", env, ""); !errors.Is(err, ErrRefused) {
		t.Errorf("development CA in the bundle passed preflight: %v", err)
	}
	noBundle := func(string) string { return filepath.Join(dir, "none") }
	if err := Preflight(false, log, "surya-gw", noBundle, "host=pg sslrootcert="+caFile+" sslmode=verify-full"); !errors.Is(err, ErrRefused) {
		t.Errorf("development root certificate in the DSN passed preflight: %v", err)
	}
	var buf bytes.Buffer
	if err := Preflight(true, slog.New(slog.NewTextHandler(&buf, nil)), "surya-gw", env, ""); err != nil ||
		!strings.Contains(buf.String(), "DEVELOPMENT MODE") {
		t.Errorf("development preflight: %v, log %q", err, buf.String())
	}
}

func TestDevCAIsNameConstrained(t *testing.T) {
	ca, err := NewCA(1)
	if err != nil {
		t.Fatal(err)
	}
	roots := x509.NewCertPool()
	roots.AddCert(ca.Cert)
	verify := func(name string) error {
		p, err := ca.Issue("x", []string{name}, false, 1)
		if err != nil {
			return err
		}
		b, _ := pem.Decode(p.CertPEM)
		c, err := x509.ParseCertificate(b.Bytes)
		if err != nil {
			return err
		}
		_, err = c.Verify(x509.VerifyOptions{Roots: roots, DNSName: name})
		return err
	}
	for _, ok := range []string{"localhost", "dex.localhost", "mcp.demo-ops.internal", "nats", "surya-agentgw"} {
		if err := verify(ok); err != nil {
			t.Errorf("%s: %v", ok, err)
		}
	}
	for _, bad := range []string{"example.com", "accounts.google.com", "localhost.evil.com"} {
		if err := verify(bad); err == nil {
			t.Errorf("development CA vouches for %s", bad)
		}
	}
	if _, err := ca.Issue("nothing", nil, false, 1); err == nil {
		t.Error("certificate with no use issued")
	}
	if !IsDevelopmentCert(ca.Cert) {
		t.Error("CA not marked")
	}
}

func TestDevelopmentModeIsVisible(t *testing.T) {
	h := http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) { _, _ = w.Write([]byte("ok")) })
	for _, on := range []bool{false, true} {
		rec := httptest.NewRecorder()
		Mark(on, h).ServeHTTP(rec, httptest.NewRequest(http.MethodGet, "/healthz", nil))
		if got := rec.Header().Get(Header) != ""; got != on {
			t.Errorf("development=%v: header present=%v", on, got)
		}
	}
	var buf bytes.Buffer
	Announce(slog.New(slog.NewTextHandler(&buf, nil)), false, "surya-gw")
	if buf.Len() != 0 {
		t.Errorf("announced while off: %q", buf.String())
	}
}

func TestDSNRootCertAndBundle(t *testing.T) {
	for dsn, want := range map[string]string{
		"host=pg sslrootcert=/a/ca.crt sslmode=verify-full":            "/a/ca.crt",
		"postgres://u@pg/db?sslrootcert=/b/ca.crt&sslmode=verify-full": "/b/ca.crt",
		"postgres://u@pg/db?sslmode=verify-full&sslrootcert=/c/ca.crt": "/c/ca.crt",
		"postgres://u@pg/db?sslmode=require":                           "",
	} {
		if got := DSNRootCert(dsn); got != want {
			t.Errorf("%s: %q", dsn, got)
		}
	}
	if SystemCABundle(func(string) string { return "" }) != "/etc/ssl/certs/ca-certificates.crt" {
		t.Error("default bundle path")
	}
}
