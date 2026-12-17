package tlspolicy

import (
	"crypto/tls"
	"crypto/x509"
	"errors"
	"net/http"
	"net/http/httptest"
	"os"
	"testing"

	"github.com/NagaRameshKB/surya/internal/tlspolicy/tlstest"
)

func TestLinkTransport(t *testing.T) {
	ca := tlstest.NewCA(t)
	srv, client := ca.Leaf(t, "ollama-tls", false), ca.Leaf(t, "surya-gw", true)
	pem, err := os.ReadFile(ca.CertFile)
	if err != nil {
		t.Fatal(err)
	}
	pool := x509.NewCertPool()
	pool.AppendCertsFromPEM(pem)
	s := httptest.NewUnstartedServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {}))
	s.TLS = Required.Apply(&tls.Config{
		Certificates: []tls.Certificate{srv.Cert}, ClientCAs: pool,
		ClientAuth: tls.RequireAndVerifyClientCert,
	})
	s.StartTLS()
	t.Cleanup(s.Close)

	get := func(tr *http.Transport, url string) (*http.Response, error) {
		defer tr.CloseIdleConnections()
		resp, err := (&http.Client{Transport: tr}).Get(url)
		if err == nil {
			_ = resp.Body.Close()
		}
		return resp, err
	}
	tr, err := Required.LinkTransport(ca.CertFile, client.CertFile, client.KeyFile)
	if err != nil {
		t.Fatal(err)
	}
	resp, err := get(tr, s.URL)
	if err != nil {
		t.Fatalf("mutual TLS link: %v", err)
	}
	if !(Result{Group: resp.TLS.CurveID}).Hybrid() {
		t.Errorf("group %v is not hybrid", resp.TLS.CurveID)
	}
	if _, err := get(tr, "http://ollama.models.svc:11434/"); !errors.Is(err, ErrPlaintext) {
		t.Errorf("plaintext to a remote host under required: %v", err)
	}
	noCert, err := Required.LinkTransport(ca.CertFile, "", "")
	if err != nil {
		t.Fatal(err)
	}
	if _, err := get(noCert, s.URL); err == nil {
		t.Error("link without a client certificate accepted by a mutual TLS server")
	}
	other := tlstest.NewCA(t)
	wrongCA, err := Required.LinkTransport(other.CertFile, client.CertFile, client.KeyFile)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := get(wrongCA, s.URL); err == nil {
		t.Error("server certificate from an untrusted CA accepted")
	}
	for name, args := range map[string][3]string{
		"no ca":       {"", client.CertFile, client.KeyFile},
		"cert no key": {ca.CertFile, client.CertFile, ""},
		"missing ca":  {"/nonexistent/ca.pem", "", ""},
		"bad cert":    {ca.CertFile, ca.CertFile, client.KeyFile},
	} {
		if _, err := Preferred.LinkTransport(args[0], args[1], args[2]); err == nil {
			t.Errorf("%s: accepted", name)
		}
	}
}
