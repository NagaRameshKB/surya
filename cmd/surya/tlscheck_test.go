package main

import (
	"bytes"
	"context"
	"crypto/tls"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/NagaRameshKB/surya/internal/tlspolicy/tlstest"
)

func TestTLSCheck(t *testing.T) {
	f := tlstest.Issue(t)
	start := func(curves []tls.CurveID) string {
		s := httptest.NewUnstartedServer(http.NotFoundHandler())
		s.TLS = &tls.Config{Certificates: []tls.Certificate{f.Cert}, CurvePreferences: curves}
		s.StartTLS()
		t.Cleanup(s.Close)
		return "https://" + s.Listener.Addr().String()
	}
	pq, classical := start(nil), start([]tls.CurveID{tls.X25519})
	check := func(args ...string) (int, string) {
		var out, errOut bytes.Buffer
		code := run(context.Background(), append([]string{"tls", "check"}, args...), &out, &errOut, func(string) string { return "" })
		return code, out.String() + errOut.String()
	}
	if code, out := check("--ca", f.CertFile, pq, classical); code != 0 ||
		!strings.Contains(out, "X25519MLKEM768, post-quantum: yes") || !strings.Contains(out, "X25519, post-quantum: no") {
		t.Errorf("preferred: %d %s", code, out)
	}
	if code, out := check("--required", "--ca", f.CertFile, pq, classical); code != 1 ||
		!strings.Contains(out, "ok   "+pq) || !strings.Contains(out, "FAIL "+classical) {
		t.Errorf("required: %d %s", code, out)
	}
	if code, _ := check(); code != 2 {
		t.Error("no targets accepted")
	}
	empty := filepath.Join(t.TempDir(), "ca.pem")
	_ = os.WriteFile(empty, []byte("x"), 0o600)
	if code, _ := check("--ca", empty, pq); code != 2 {
		t.Error("bad CA file accepted")
	}
	if code, out := check(pq); code != 1 || !strings.Contains(out, "FAIL") {
		t.Errorf("untrusted certificate accepted: %s", out)
	}
}
