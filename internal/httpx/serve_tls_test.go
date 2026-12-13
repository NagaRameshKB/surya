package httpx

import (
	"context"
	"crypto/tls"
	"crypto/x509"
	"log/slog"
	"net"
	"net/http"
	"testing"
	"time"

	"github.com/NagaRameshKB/surya/internal/tlspolicy"
	"github.com/NagaRameshKB/surya/internal/tlspolicy/tlstest"
)

// TestServeTLSUsesThePolicy proves ListenAndServeTLS keeps the server's policy config: the
// gateway answers over TLS 1.3 with X25519MLKEM768 and, when required, refuses classical clients.
func TestServeTLSUsesThePolicy(t *testing.T) {
	f := tlstest.Issue(t)
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	addr := ln.Addr().String()
	_ = ln.Close()
	srv := &http.Server{
		Addr: addr, Handler: http.NotFoundHandler(), ReadHeaderTimeout: time.Second,
		TLSConfig: tlspolicy.Required.Apply(nil),
	}
	ctx, cancel := context.WithCancel(context.Background())
	done := make(chan error, 1)
	go func() { done <- Serve(ctx, srv, f.CertFile, f.KeyFile, slog.New(slog.DiscardHandler)) }()
	defer func() { cancel(); <-done }()
	roots := x509.NewCertPool()
	roots.AddCert(f.Cert.Leaf)
	get := func(curves []tls.CurveID) (*tls.ConnectionState, error) {
		tr := &http.Transport{TLSClientConfig: &tls.Config{RootCAs: roots, CurvePreferences: curves}}
		defer tr.CloseIdleConnections()
		var err error
		for range 50 {
			var resp *http.Response
			if resp, err = (&http.Client{Transport: tr}).Get("https://" + addr + "/"); err == nil {
				_ = resp.Body.Close()
				return resp.TLS, nil
			}
			time.Sleep(20 * time.Millisecond)
		}
		return nil, err
	}
	st, err := get(nil)
	if err != nil {
		t.Fatal(err)
	}
	if st.Version != tls.VersionTLS13 || st.CurveID != tls.X25519MLKEM768 {
		t.Errorf("version %x curve %v", st.Version, st.CurveID)
	}
	if _, err := get([]tls.CurveID{tls.X25519, tls.CurveP256}); err == nil {
		t.Error("required server accepted a classical-only client")
	}
}
