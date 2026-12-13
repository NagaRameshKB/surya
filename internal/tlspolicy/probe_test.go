package tlspolicy

import (
	"context"
	"crypto/tls"
	"crypto/x509"
	"net"
	"net/http"
	"os"
	"strings"
	"testing"
	"time"

	natsserver "github.com/nats-io/nats-server/v2/server"

	"github.com/NagaRameshKB/surya/internal/tlspolicy/tlstest"
)

func probeCtx(t *testing.T) context.Context {
	t.Helper()
	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	t.Cleanup(cancel)
	return ctx
}

func TestProbeHTTPS(t *testing.T) {
	s := server(t, Preferred.Apply(nil))
	trust := s.Client().Transport.(*http.Transport).TLSClientConfig
	r, err := Required.Probe(probeCtx(t), "https://"+s.Listener.Addr().String(), trust)
	if err != nil || r.Version != tls.VersionTLS13 || r.Group != tls.X25519MLKEM768 || !r.Hybrid() {
		t.Errorf("probe = %+v, %v", r, err)
	}
	legacy := server(t, &tls.Config{CurvePreferences: []tls.CurveID{tls.CurveP256}})
	r, err = Preferred.Probe(probeCtx(t), "tls://"+legacy.Listener.Addr().String(), trust)
	if err != nil || r.Hybrid() || r.Group != tls.CurveP256 {
		t.Errorf("classical probe = %+v, %v", r, err)
	}
	if _, err := Required.Probe(probeCtx(t), "tls://"+legacy.Listener.Addr().String(), trust); err == nil {
		t.Error("required probe accepted a classical-only peer")
	}
}

func TestProbeNATS(t *testing.T) {
	f := tlstest.Issue(t)
	s, err := natsserver.NewServer(&natsserver.Options{
		Host: "127.0.0.1", Port: -1, NoLog: true, NoSigs: true, TLS: true,
		TLSConfig: &tls.Config{Certificates: []tls.Certificate{f.Cert}},
	})
	if err != nil {
		t.Fatal(err)
	}
	go s.Start()
	if !s.ReadyForConnections(10 * time.Second) {
		t.Fatal("nats not ready")
	}
	defer s.Shutdown()
	trust := &tls.Config{RootCAs: x509.NewCertPool()}
	trust.RootCAs.AddCert(f.Cert.Leaf)
	r, err := Required.Probe(probeCtx(t), "nats://"+s.Addr().String(), trust)
	if err != nil || !r.Hybrid() {
		t.Errorf("nats probe = %+v, %v", r, err)
	}
}

func TestProbePostgres(t *testing.T) {
	// A server that answers SSLRequest with 'N' (ssl=off) is reported, not silently plaintext.
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = ln.Close() }()
	go func() {
		c, err := ln.Accept()
		if err != nil {
			return
		}
		buf := make([]byte, 8)
		_, _ = c.Read(buf)
		_, _ = c.Write([]byte("N"))
		_ = c.Close()
	}()
	if _, err := Preferred.Probe(probeCtx(t), "postgres://"+ln.Addr().String(), nil); err == nil || !strings.Contains(err.Error(), "refused TLS") {
		t.Errorf("ssl=off: %v", err)
	}
	dsn, ca := os.Getenv("SURYA_TEST_PG_DSN"), os.Getenv("SURYA_TEST_PG_TLS_CA")
	if dsn == "" || ca == "" {
		t.Skip("live check needs scripts/pg-test.sh")
	}
	trust, err := Preferred.Client(ca, "")
	if err != nil {
		t.Fatal(err)
	}
	port := strings.Fields(dsn[strings.Index(dsn, "port="):])[0][len("port="):]
	r, err := Preferred.Probe(probeCtx(t), "postgres://127.0.0.1:"+port, trust)
	if err != nil || r.Version != tls.VersionTLS13 {
		t.Errorf("postgres probe = %+v, %v", r, err)
	}
}

func TestProbeRejectsBadTargets(t *testing.T) {
	ctx := probeCtx(t)
	for _, target := range []string{"api.example.com:443", "https://api.example.com", "%zz", "ftp://127.0.0.1:1"} {
		if _, err := Preferred.Probe(ctx, target, nil); err == nil {
			t.Errorf("%q accepted", target)
		}
	}
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	addr := ln.Addr().String()
	_ = ln.Close()
	if _, err := Preferred.Probe(ctx, "https://"+addr, nil); err == nil {
		t.Error("closed port accepted")
	}
}
