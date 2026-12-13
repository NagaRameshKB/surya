package tlspolicy

import (
	"context"
	"crypto/tls"
	"os"
	"path/filepath"
	"testing"

	"github.com/NagaRameshKB/surya/internal/tlspolicy/tlstest"
)

func TestCheckListener(t *testing.T) {
	cases := []struct {
		m    Mode
		addr string
		tls  bool
		ok   bool
	}{
		{Preferred, ":8443", false, true},
		{Required, ":8443", true, true},
		{Required, ":8443", false, false},
		{Required, "0.0.0.0:8443", false, false},
		{Required, "127.0.0.1:8443", false, true},
		{Required, "[::1]:8443", false, true},
		{Required, "no-port", false, false},
	}
	for _, c := range cases {
		if err := c.m.CheckListener(c.addr, c.tls); (err == nil) != c.ok {
			t.Errorf("%s %s tls=%v: %v", c.m, c.addr, c.tls, err)
		}
	}
}

func TestClient(t *testing.T) {
	f := tlstest.Issue(t)
	c, err := Required.Client(f.CertFile, "temporal.internal")
	if err != nil || c.RootCAs == nil || c.ServerName != "temporal.internal" || c.MinVersion != tls.VersionTLS13 || len(c.CurvePreferences) != 3 {
		t.Fatalf("Client = %+v, %v", c, err)
	}
	if c, err := Preferred.Client("", ""); err != nil || c.RootCAs != nil {
		t.Errorf("system roots: %+v %v", c, err)
	}
	if _, err := Preferred.Client(filepath.Join(t.TempDir(), "missing.pem"), ""); err == nil {
		t.Error("missing CA file accepted")
	}
	empty := filepath.Join(t.TempDir(), "empty.pem")
	if err := os.WriteFile(empty, []byte("not a cert"), 0o600); err != nil {
		t.Fatal(err)
	}
	if _, err := Preferred.Client(empty, ""); err == nil {
		t.Error("CA file without certificates accepted")
	}
}

func TestPool(t *testing.T) {
	ctx := context.Background()
	if _, err := Preferred.Pool(ctx, "::not a dsn::"); err == nil {
		t.Error("malformed DSN accepted")
	}
	if _, err := Required.Pool(ctx, "host=db.example user=x sslmode=disable"); err == nil {
		t.Error("required accepted a plaintext remote pool")
	}
	p, err := Required.Pool(ctx, "host=db.example user=x sslmode=verify-full")
	if err != nil {
		t.Fatal(err)
	}
	defer p.Close()
	tc := p.Config().ConnConfig.TLSConfig
	if tc == nil || tc.MinVersion != tls.VersionTLS13 || len(tc.CurvePreferences) != 3 {
		t.Errorf("pool TLS = %+v", tc)
	}
}

func TestConnAndFromEnv(t *testing.T) {
	env := func(v string) func(string) string { return func(string) string { return v } }
	if m, err := FromEnv(env("")); err != nil || m != Preferred {
		t.Errorf("FromEnv empty = %q %v", m, err)
	}
	if m, err := FromEnv(env("required")); err != nil || m != Required {
		t.Errorf("FromEnv required = %q %v", m, err)
	}
	if _, err := FromEnv(env("off")); err == nil {
		t.Error("FromEnv accepted an unknown mode")
	}
	ctx := context.Background()
	if _, err := Preferred.Conn(ctx, "::not a dsn::"); err == nil {
		t.Error("malformed DSN accepted")
	}
	if _, err := Required.Conn(ctx, "host=db.example user=x sslmode=disable"); err == nil {
		t.Error("required accepted a plaintext remote connection")
	}
	if _, err := Preferred.Conn(ctx, "host=127.0.0.1 port=1 user=x sslmode=disable connect_timeout=1"); err == nil {
		t.Error("connected to a closed port")
	}
}
