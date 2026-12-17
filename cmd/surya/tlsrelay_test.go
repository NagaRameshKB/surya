package main

import (
	"bytes"
	"context"
	"strings"
	"testing"
	"time"

	"github.com/NagaRameshKB/surya/internal/tlspolicy/tlstest"
)

func TestTLSRelayCommand(t *testing.T) {
	ca := tlstest.NewCA(t)
	srv := ca.Leaf(t, "ollama-tls", false)
	relay := func(ctx context.Context, args ...string) (int, string) {
		var out, errOut bytes.Buffer
		code := run(ctx, append([]string{"tls-relay"}, args...), &out, &errOut, func(string) string { return "" })
		return code, out.String() + errOut.String()
	}
	valid := []string{
		"--listen", "127.0.0.1:0", "--upstream", "127.0.0.1:11434", "--cert", srv.CertFile,
		"--key", srv.KeyFile, "--client-ca", ca.CertFile, "--allow-cn", "surya-gw,surya-agentgw",
	}
	with := func(flag, value string) []string {
		a := append([]string(nil), valid...)
		for i := range a {
			if a[i] == flag {
				a[i+1] = value
			}
		}
		return a
	}
	for name, args := range map[string][]string{
		"remote upstream": with("--upstream", "ollama:11434"),
		"no allowed cn":   with("--allow-cn", ""),
		"no client ca":    with("--client-ca", ""),
		"unknown flag":    append(valid, "--insecure"),
		"extra argument":  append(valid, "extra"),
	} {
		if code, out := relay(context.Background(), args...); code != 2 {
			t.Errorf("%s: exit %d: %s", name, code, out)
		}
	}
	if code, out := relay(context.Background(), with("--cert", "/nonexistent.pem")...); code != 1 {
		t.Errorf("unreadable certificate: exit %d: %s", code, out)
	}
	ctx, cancel := context.WithTimeout(context.Background(), 200*time.Millisecond)
	defer cancel()
	if code, out := relay(ctx, valid...); code != 0 || !strings.Contains(out, "tls-relay: listening") {
		t.Errorf("relay: exit %d: %s", code, out)
	}
	if _, out := relay(context.Background()); !strings.Contains(out, "usage: surya tls-relay") {
		t.Errorf("usage missing: %s", out)
	}
}
