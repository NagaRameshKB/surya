package plane

import (
	"crypto/tls"
	"testing"
	"time"

	"github.com/nats-io/nats-server/v2/server"
	"github.com/nats-io/nats.go"

	"github.com/NagaRameshKB/surya/internal/tlspolicy/tlstest"
)

func cfg(mode, url, ca string) Config {
	var c Config
	c.PostQuantumTLS, c.NATS.URL, c.NATS.CAFile = mode, url, ca
	return c
}

func TestNATSTLSOptions(t *testing.T) {
	cases := []struct {
		c    Config
		opts int // -1 = refused
	}{
		{cfg("", "nats://nats.surya.svc:4222", ""), 0},
		{cfg("preferred", "tls://nats.surya.svc:4222", ""), 1},
		{cfg("preferred", "nats://127.0.0.1:4222", "/ca.pem"), 2},
		{cfg("required", "tls://a:4222,tls://b:4222", "/ca.pem"), 2},
		{cfg("required", "nats://127.0.0.1:4222", ""), 0},
		{cfg("required", "nats://nats.surya.svc:4222", ""), -1},
		{cfg("required", "tls://a:4222, nats://b:4222", ""), -1},
		{cfg("bogus", "tls://a:4222", ""), -1},
		{cfg("", "nats://%zz", ""), -1},
	}
	withCert := cfg("preferred", "nats://nats:4222", "/ca.pem")
	withCert.NATS.CertFile, withCert.NATS.KeyFile = "/c.pem", "/k.pem"
	certOnly := withCert
	certOnly.NATS.KeyFile = ""
	noCA := cfg("preferred", "nats://nats:4222", "")
	noCA.NATS.CertFile, noCA.NATS.KeyFile = "/c.pem", "/k.pem"
	cases = append(cases, []struct {
		c    Config
		opts int
	}{{withCert, 3}, {certOnly, -1}, {noCA, 2}}...) // a client certificate forces TLS
	for _, tc := range cases {
		opts, err := natsTLS(tc.c)
		if (err != nil) != (tc.opts < 0) || (err == nil && len(opts) != tc.opts) {
			t.Errorf("%s %s ca=%q: %d options, err %v; want %d", tc.c.PostQuantumTLS, tc.c.NATS.URL, tc.c.NATS.CAFile, len(opts), err, tc.opts)
		}
	}
}

// tlsServer runs a NATS server that only speaks TLS with the given key-exchange groups.
func tlsServer(t *testing.T, f tlstest.Files, curves []tls.CurveID) string {
	t.Helper()
	s, err := server.NewServer(&server.Options{
		Host: "127.0.0.1", Port: -1, NoLog: true, NoSigs: true, TLS: true,
		TLSConfig: &tls.Config{Certificates: []tls.Certificate{f.Cert}, MinVersion: tls.VersionTLS12, CurvePreferences: curves},
	})
	if err != nil {
		t.Fatal(err)
	}
	go s.Start()
	if !s.ReadyForConnections(10 * time.Second) {
		t.Fatal("nats: not ready")
	}
	t.Cleanup(s.Shutdown)
	return "tls://" + s.Addr().String()
}

func connect(t *testing.T, c Config) (*nats.Conn, error) {
	t.Helper()
	opts, err := natsTLS(c)
	if err != nil {
		t.Fatal(err)
	}
	return nats.Connect(c.NATS.URL, append(opts, nats.MaxReconnects(0), nats.Timeout(2*time.Second))...)
}

func TestNATSHandshakeIsPostQuantum(t *testing.T) {
	f := tlstest.Issue(t)
	for _, mode := range []string{"preferred", "required"} {
		nc, err := connect(t, cfg(mode, tlsServer(t, f, nil), f.CertFile))
		if err != nil {
			t.Fatalf("%s: %v", mode, err)
		}
		st, err := nc.TLSConnectionState()
		nc.Close()
		if err != nil || st.Version != tls.VersionTLS13 || st.CurveID != tls.X25519MLKEM768 {
			t.Errorf("%s: version %x curve %v err %v", mode, st.Version, st.CurveID, err)
		}
	}
	classical := tlsServer(t, f, []tls.CurveID{tls.X25519})
	if nc, err := connect(t, cfg("required", classical, f.CertFile)); err == nil {
		nc.Close()
		t.Error("required connected to a classical-only NATS server")
	}
	nc, err := connect(t, cfg("preferred", classical, f.CertFile))
	if err != nil {
		t.Fatalf("preferred refused a classical TLS 1.3 NATS server: %v", err)
	}
	nc.Close()
}
