package main

import (
	"bytes"
	"context"
	"crypto/tls"
	"net/http/httptest"
	"path/filepath"
	"strings"
	"testing"
)

// surya dev token signs a quick-start user in with both gateways as the audience, prints only the
// token, and refuses users the quick start did not create and an unreachable or silent Dex.
func TestDevToken(t *testing.T) {
	dir := devInitDir(t)
	var scopes []string
	f := &fakeGateway{scopes: &scopes}
	srv := httptest.NewUnstartedServer(f)
	cert, err := tls.LoadX509KeyPair(filepath.Join(dir, "config/tls/tls.crt"), filepath.Join(dir, "config/tls/tls.key"))
	if err != nil {
		t.Fatal(err)
	}
	srv.TLS = &tls.Config{Certificates: []tls.Certificate{cert}, MinVersion: tls.VersionTLS13}
	srv.StartTLS()
	t.Cleanup(srv.Close)
	dex := strings.Replace(srv.URL, "127.0.0.1", "localhost", 1)
	ctx := context.Background()
	var out, errOut bytes.Buffer
	if c := run(ctx, []string{"dev", "token", "--dir", dir, "--dex", dex, "agent"}, &out, &errOut, noEnv); c != 0 {
		t.Fatalf("token: %d %s", c, errOut.String())
	}
	if out.String() != "tok:agent"+userDomain+"\n" {
		t.Fatalf("token output %q", out.String())
	}
	if len(scopes) != 1 || !strings.Contains(scopes[0], "client_id:surya-gw") || !strings.Contains(scopes[0], "client_id:surya-agentgw") {
		t.Fatalf("token scopes %q: want both gateways as audience", scopes)
	}
	if c := run(ctx, []string{"dev", "token", "--dir", dir, "--dex", dex, "--launch", "agent"}, &out, &errOut, noEnv); c != 0 ||
		len(scopes) != 2 || !strings.HasSuffix(scopes[1], "client_id:surya-launch") || strings.Contains(scopes[1], "gw") {
		t.Fatalf("launch token: %d, scopes %q: want the launch audience only", c, scopes)
	}
	for _, args := range [][]string{
		{"dev", "token", "--dir", dir},
		{"dev", "token", "agent"},
		{"dev", "token", "--dir", dir, "nobody"},
		{"dev", "token", "--dir", dir, "agent", "extra"},
	} {
		if c := run(ctx, args, &out, &errOut, noEnv); c != 2 {
			t.Errorf("%v: %d, want usage error", args, c)
		}
	}
	for _, args := range [][]string{
		{"dev", "token", "--dir", t.TempDir(), "agent"},
		{"dev", "token", "--dir", dir, "--dex", "https://127.0.0.1:1", "agent"},
	} {
		if c := run(ctx, args, &out, &errOut, noEnv); c != 1 {
			t.Errorf("%v: %d, want failure", args, c)
		}
	}
	f.noToken = true
	if c := run(ctx, []string{"dev", "token", "--dir", dir, "--dex", dex, "agent"}, &out, &errOut, noEnv); c != 1 {
		t.Errorf("Dex without a token: %d", c)
	}
}
