package plane_test

import (
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/pem"
	"math/big"
	"net"
	"os"
	"path/filepath"
	"regexp"
	"strings"
	"testing"
	"time"

	"github.com/nats-io/nats-server/v2/server"
	"github.com/nats-io/nats.go"
	"github.com/nats-io/nats.go/jetstream"

	"github.com/NagaRameshKB/surya/internal/audit"
	"github.com/NagaRameshKB/surya/internal/authz"
	"github.com/NagaRameshKB/surya/internal/console"
	"github.com/NagaRameshKB/surya/internal/killswitch"
	"github.com/NagaRameshKB/surya/internal/killswitch/kstest"
	"github.com/NagaRameshKB/surya/internal/killswitch/plane"
	"github.com/NagaRameshKB/surya/internal/registry/signing"
	"github.com/NagaRameshKB/surya/internal/tenancy"
)

// pki is a throw-away CA with a NATS server certificate and named client certificates,
// laid out like deploy/compose/make-pki.sh writes them.
type pki struct {
	dir    string
	ca     *x509.Certificate
	caKey  *ecdsa.PrivateKey
	serial int64
}

func newPKI(t *testing.T) *pki {
	t.Helper()
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	tmpl := &x509.Certificate{
		SerialNumber: big.NewInt(1), Subject: pkix.Name{CommonName: "surya-compose-ca"},
		NotBefore: time.Now().Add(-time.Hour), NotAfter: time.Now().Add(time.Hour),
		IsCA: true, BasicConstraintsValid: true, KeyUsage: x509.KeyUsageCertSign,
	}
	der, err := x509.CreateCertificate(rand.Reader, tmpl, tmpl, &key.PublicKey, key)
	if err != nil {
		t.Fatal(err)
	}
	ca, _ := x509.ParseCertificate(der)
	p := &pki{dir: t.TempDir(), ca: ca, caKey: key, serial: 1}
	p.write(t, "ca.crt", "CERTIFICATE", der)
	return p
}

func (p *pki) write(t *testing.T, name, typ string, der []byte) string {
	t.Helper()
	path := filepath.Join(p.dir, name)
	if err := os.MkdirAll(filepath.Dir(path), 0o700); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(path, pem.EncodeToMemory(&pem.Block{Type: typ, Bytes: der}), 0o600); err != nil {
		t.Fatal(err)
	}
	return path
}

// issue writes <name>/tls.crt and <name>/tls.key for subject CN=cn.
func (p *pki) issue(t *testing.T, name, cn string, server bool) (string, string) {
	t.Helper()
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	p.serial++
	tmpl := &x509.Certificate{
		SerialNumber: big.NewInt(p.serial), Subject: pkix.Name{CommonName: cn},
		NotBefore: time.Now().Add(-time.Hour), NotAfter: time.Now().Add(time.Hour),
		KeyUsage: x509.KeyUsageDigitalSignature, ExtKeyUsage: []x509.ExtKeyUsage{x509.ExtKeyUsageClientAuth},
	}
	if server {
		tmpl.ExtKeyUsage = []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth}
		tmpl.IPAddresses = []net.IP{net.ParseIP("127.0.0.1")}
	}
	der, err := x509.CreateCertificate(rand.Reader, tmpl, p.ca, &key.PublicKey, p.caKey)
	if err != nil {
		t.Fatal(err)
	}
	kder, err := x509.MarshalECPrivateKey(key)
	if err != nil {
		t.Fatal(err)
	}
	return p.write(t, name+"/tls.crt", "CERTIFICATE", der), p.write(t, name+"/tls.key", "EC PRIVATE KEY", kder)
}

// composeNATS starts nats-server from the shipped deploy/compose/config/nats.conf. Only the
// host paths, the port and the store directory are changed; users and permissions are as
// shipped.
func composeNATS(t *testing.T, p *pki) string {
	t.Helper()
	raw, err := os.ReadFile("../../../deploy/compose/config/nats.conf")
	if err != nil {
		t.Fatal(err)
	}
	p.issue(t, "nats", "nats", true)
	conf := strings.ReplaceAll(string(raw), "/etc/surya/pki", p.dir)
	conf = strings.Replace(conf, `listen: "0.0.0.0:4222"`, `listen: "127.0.0.1:-1"`, 1)
	conf = regexp.MustCompile(`(?m)^http_port: .*$`).ReplaceAllString(conf, "")
	conf = strings.Replace(conf, `store_dir: "/data"`, `store_dir: "`+t.TempDir()+`"`, 1)
	file := filepath.Join(t.TempDir(), "nats.conf")
	if err := os.WriteFile(file, []byte(conf), 0o600); err != nil {
		t.Fatal(err)
	}
	opts, err := server.ProcessConfigFile(file)
	if err != nil {
		t.Fatal(err)
	}
	opts.NoLog, opts.NoSigs = true, true
	s, err := server.NewServer(opts)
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

func clientConfig(url string, p *pki, cert, key string) plane.Config {
	var c plane.Config
	c.NATS.URL, c.NATS.CAFile, c.NATS.CertFile, c.NATS.KeyFile = url, filepath.Join(p.dir, "ca.crt"), cert, key
	return c
}

func connect(url string, p *pki, cert, key string, errs chan<- error) (*nats.Conn, error) {
	opts := []nats.Option{nats.RootCAs(filepath.Join(p.dir, "ca.crt")), nats.MaxReconnects(0)}
	if cert != "" {
		opts = append(opts, nats.ClientCert(cert, key))
	}
	if errs != nil {
		opts = append(opts, nats.ErrorHandler(func(_ *nats.Conn, _ *nats.Subscription, err error) { errs <- err }))
	}
	return nats.Connect(url, opts...)
}

// TestComposeNATSAuthenticatesAndScopesClients: the shipped Compose
// NATS refuses clients without a mapped certificate, runs the kill switch (with its durable
// audit spool) for both gateways, and refuses halt-state writes, spool messages and
// heartbeats from the LLM gateway's identity.
func TestComposeNATSAuthenticatesAndScopesClients(t *testing.T) {
	p := newPKI(t)
	url := composeNATS(t, p)
	agCert, agKey := p.issue(t, "agentgw", "surya-agentgw", false)
	gwCert, gwKey := p.issue(t, "gateway", "surya-gw", false)
	inCert, inKey := p.issue(t, "intruder", "ollama", false)

	if nc, err := connect(url, p, "", "", nil); err == nil {
		nc.Close()
		t.Fatal("a client without a certificate connected")
	}
	if nc, err := connect(url, p, inCert, inKey, nil); err == nil {
		nc.Close()
		t.Fatal("a CA-signed certificate with no mapped user connected")
	}

	// agentgw: the controller (bootstrap + heartbeats) and its own plane, as Build wires them.
	key, err := signing.GenerateKey(signing.HybridMLDSA65)
	if err != nil {
		t.Fatal(err)
	}
	agc := clientConfig(url, p, agCert, agKey)
	agc.Killswitch.PublicKeys = map[string]string{kstest.KeyID: key.Public().String()}
	ag, err := plane.Start(agc, nil)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(ag.Close)
	az, err := authz.New(context.Background())
	if err != nil {
		t.Fatal(err)
	}
	ctl, err := killswitch.NewController(context.Background(), ag.NC, killswitch.Config{
		ID: "agentgw", KeyID: kstest.KeyID, Key: key, Authz: az, Audit: nopAudit{}, Bootstrap: true,
		SpoolKey: make([]byte, 32), // the durable audit spool's stream and consumer
	})
	if err != nil {
		t.Fatalf("controller under the agentgw identity: %v", err)
	}
	ctx, cancel := context.WithCancel(context.Background())
	t.Cleanup(func() { cancel(); ctl.Close() })
	go ctl.Heartbeat(ctx, 50*time.Millisecond)
	kstest.WaitRunning(t, ag.State)
	agjs, err := jetstream.New(ag.NC)
	if err != nil {
		t.Fatal(err)
	}
	pctx, pcancel := context.WithTimeout(context.Background(), 2*time.Second)
	defer pcancel()
	if _, err := agjs.Publish(pctx, killswitch.SubjectSpool+"t.e", []byte("x")); err != nil {
		t.Fatalf("agentgw cannot spool halt audit events: %v", err) // the drain drops this one: it does not open
	}
	slots, err := console.NewNATSSlots(pctx, ag.NC, make([]byte, 32), 1, 0)
	if err != nil {
		t.Fatalf("agentgw cannot create the console stream slots: %v", err)
	}
	slot, err := slots.Acquire(pctx, tenancy.Principal{Issuer: "i", Subject: "s", TenantID: "t", EnvironmentID: "e"}, 1)
	if err != nil {
		t.Fatalf("agentgw cannot take a console stream slot: %v", err)
	}
	slot.Release()

	// surya-gw: its plane watches halt state and heartbeats and reaches RUNNING.
	gwc := clientConfig(url, p, gwCert, gwKey)
	gwc.Killswitch.PublicKeys = agc.Killswitch.PublicKeys
	gw, err := plane.Start(gwc, nil)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(gw.Close)
	kstest.WaitRunning(t, gw.State)

	// ... but its identity can neither write halt state nor forge heartbeats.
	errs := make(chan error, 64)
	nc, err := connect(url, p, gwCert, gwKey, errs)
	if err != nil {
		t.Fatal(err)
	}
	defer nc.Close()
	js, err := jetstream.New(nc)
	if err != nil {
		t.Fatal(err)
	}
	kv, err := js.KeyValue(context.Background(), killswitch.BucketGlobal)
	if err != nil {
		t.Fatalf("surya-gw cannot read halt state: %v", err)
	}
	wctx, wcancel := context.WithTimeout(context.Background(), 2*time.Second)
	defer wcancel()
	if _, err := kv.Put(wctx, killswitch.KeyGlobal, []byte("replay")); err == nil {
		t.Fatal("surya-gw wrote the global halt state")
	}
	if err := kv.Delete(wctx, killswitch.KeyGlobal); err == nil {
		t.Fatal("surya-gw deleted the global halt state")
	}
	// The server refuses the publish itself (not a missing stream): a core publish, so the
	// refusal arrives as the connection's permissions violation for that subject.
	if err := nc.Publish(killswitch.SubjectSpool+"t.e", []byte("forged audit")); err != nil {
		t.Fatal(err)
	}
	_ = nc.Flush()
	waitViolation(t, errs, killswitch.SubjectSpool)
	if err := nc.Publish(killswitch.SubjectBeat, []byte("forged")); err != nil {
		t.Fatal(err)
	}
	_ = nc.Flush()
	waitViolation(t, errs, killswitch.SubjectBeat)
	if gw.State.Check("") != nil || ag.State.Check("") != nil {
		t.Fatal("refused writes disturbed the running planes")
	}
}

type nopAudit struct{}

func (nopAudit) Record(context.Context, audit.Event) error { return nil }

// waitViolation waits for the server's permissions violation on subject, skipping earlier ones.
func waitViolation(t *testing.T, errs <-chan error, subject string) {
	t.Helper()
	deadline := time.After(2 * time.Second)
	for {
		select {
		case err := <-errs:
			if strings.Contains(strings.ToLower(err.Error()), "permissions violation") && strings.Contains(err.Error(), subject) {
				return
			}
		case <-deadline:
			t.Fatalf("no permissions violation for %s", subject)
		}
	}
}
