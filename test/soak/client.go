//go:build soak

package soak

import (
	"bytes"
	"context"
	"crypto/tls"
	"crypto/x509"
	"encoding/json"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/url"
	"os"
	"os/exec"
	"path/filepath"
	"sort"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	"github.com/NagaRameshKB/surya/internal/tlspolicy"
)

const (
	project   = "surya-quickstart"
	dexIssuer = "https://dex.localhost:5556/dex"
)

// replica is one gateway container and the loopback URL it is published on.
type replica struct{ name, url string }

// users are one tenant's Dex users (surya dev seed --tenants 2): the second tenant's carry
// the suffix "-2" and share the first's development passwords.
type users struct{ tenant, operator, approver, admin string }

func tenantUsers(suffix string) users {
	return users{tenant: "quickstart" + suffix, operator: "operator" + suffix, approver: "approver" + suffix, admin: "admin" + suffix}
}

// tenants are the soak's two tenants: load, halts and probes are spread over both.
var tenants = []users{tenantUsers(""), tenantUsers("-2")}

// stack is the running quick start with the soak overlay (test/soak/soak.sh).
type stack struct {
	dir      string // the quick-start directory (deploy/compose/.quickstart)
	agentgw  []replica
	gw       []replica
	http     *http.Client
	sec      map[string]string
	next     atomic.Uint64
	mu       sync.Mutex
	tokens   map[string]token
	tokenTTL time.Duration
	starts   <-chan time.Time // one run start per tick (load.go)
}

type token struct {
	v   string
	exp time.Time
}

func newStack(dir string, startEvery time.Duration) (*stack, error) {
	sec := map[string]string{}
	for _, n := range []string{"DEX_CLIENT_SECRET", "QUICKSTART_PASSWORD_OPERATOR", "QUICKSTART_PASSWORD_APPROVER", "QUICKSTART_PASSWORD_ADMIN"} {
		raw, err := os.ReadFile(filepath.Join(dir, "secrets", n)) // #nosec G304 -- fixed names in the quick-start dir
		if err != nil {
			return nil, fmt.Errorf("quick-start secrets (run as root after soak.sh up): %w", err)
		}
		sec[n] = strings.TrimSpace(string(raw))
	}
	pem, err := os.ReadFile(filepath.Join(dir, "pki", "ca.crt")) // #nosec G304 -- the quick-start dir
	if err != nil {
		return nil, err
	}
	roots := x509.NewCertPool()
	roots.AppendCertsFromPEM(pem)
	// Every name the driver dials is published on loopback: the gateways as localhost:<port>,
	// Dex as dex.localhost (its issuer). TLS 1.3 with hybrid post-quantum key exchange only.
	d := &net.Dialer{Timeout: 10 * time.Second}
	tr := &http.Transport{
		TLSClientConfig: tlspolicy.Required.Apply(&tls.Config{RootCAs: roots}),
		DialContext: func(ctx context.Context, network, addr string) (net.Conn, error) {
			_, port, err := net.SplitHostPort(addr)
			if err != nil {
				return nil, err
			}
			return d.DialContext(ctx, network, net.JoinHostPort("127.0.0.1", port))
		},
		MaxIdleConnsPerHost: 16,
	}
	s := &stack{
		dir: dir, sec: sec, tokens: map[string]token{}, tokenTTL: 45 * time.Minute,
		http: &http.Client{Timeout: 60 * time.Second, Transport: tr}, starts: time.NewTicker(startEvery).C,
	}
	if s.agentgw, err = discover("surya-agentgw"); err != nil {
		return nil, err
	}
	if s.gw, err = discover("surya-gw"); err != nil {
		return nil, err
	}
	return s, nil
}

// discover lists the replicas of service and the loopback port each one publishes.
func discover(service string) ([]replica, error) {
	out, err := exec.Command("docker", "ps", "--filter", "label=com.docker.compose.project="+project, // #nosec G204 -- fixed args
		"--filter", "label=com.docker.compose.service="+service, "--format", "{{.Names}}\t{{.Ports}}").Output()
	if err != nil {
		return nil, fmt.Errorf("docker ps %s: %w", service, err)
	}
	rs, err := parseReplicas(string(out))
	if err == nil && len(rs) < 3 {
		err = fmt.Errorf("%s has %d replicas, want 3 (compose.soak.yaml)", service, len(rs))
	}
	return rs, err
}

// parseReplicas reads `docker ps` lines "<name>\t127.0.0.1:8445->8444/tcp", sorted by name.
func parseReplicas(out string) ([]replica, error) {
	var rs []replica
	for _, line := range strings.Split(strings.TrimSpace(out), "\n") {
		name, ports, ok := strings.Cut(line, "\t")
		if !ok {
			continue
		}
		host, _, ok := strings.Cut(ports, "->")
		_, port, err := net.SplitHostPort(strings.TrimSpace(host))
		if !ok || err != nil {
			return nil, fmt.Errorf("no published port for %s in %q", name, ports)
		}
		rs = append(rs, replica{name: name, url: "https://localhost:" + port})
	}
	sort.Slice(rs, func(i, j int) bool { return rs[i].name < rs[j].name })
	return rs, nil
}

// pick returns the next replica in turn, so consecutive calls land on different replicas.
func (s *stack) pick(rs []replica) replica { return rs[s.next.Add(1)%uint64(len(rs))] }

// token returns an ID token for user with audience aud, signing in again before it expires.
func (s *stack) token(ctx context.Context, user, aud string) (string, error) {
	key := user + "/" + aud
	s.mu.Lock()
	t := s.tokens[key]
	s.mu.Unlock()
	if t.v != "" && time.Now().Before(t.exp) {
		return t.v, nil
	}
	form := url.Values{
		"grant_type": {"password"}, "username": {user + "@quickstart.localhost"},
		"password": {s.sec["QUICKSTART_PASSWORD_"+strings.ToUpper(strings.TrimSuffix(user, "-2"))]},
		"scope":    {"openid groups audience:server:client_id:" + aud},
	}
	req, err := http.NewRequestWithContext(ctx, http.MethodPost, dexIssuer+"/token", strings.NewReader(form.Encode()))
	if err != nil {
		return "", err
	}
	req.SetBasicAuth("surya-quickstart-cli", s.sec["DEX_CLIENT_SECRET"])
	req.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	raw, _, err := s.do(req)
	if err != nil {
		return "", fmt.Errorf("sign in as %s: %w", user, err)
	}
	var r struct {
		IDToken string `json:"id_token"`
	}
	if json.Unmarshal(raw, &r) != nil || r.IDToken == "" {
		return "", fmt.Errorf("sign in as %s: no token", user)
	}
	s.mu.Lock()
	s.tokens[key] = token{v: r.IDToken, exp: time.Now().Add(s.tokenTTL)}
	s.mu.Unlock()
	return r.IDToken, nil
}

// call sends an authenticated request to one replica; aud is the gateway's client id.
func (s *stack) call(ctx context.Context, r replica, user, aud, method, path, body string) ([]byte, int, error) {
	tok, err := s.token(ctx, user, aud)
	if err != nil {
		return nil, 0, err
	}
	req, err := http.NewRequestWithContext(ctx, method, r.url+path, strings.NewReader(body))
	if err != nil {
		return nil, 0, err
	}
	req.Header.Set("Authorization", "Bearer "+tok)
	req.Header.Set("Content-Type", "application/json")
	req.Header.Set("A2A-Version", "1.0")
	return s.do(req)
}

func (s *stack) do(req *http.Request) ([]byte, int, error) {
	resp, err := s.http.Do(req)
	if err != nil {
		return nil, 0, err
	}
	defer func() { _ = resp.Body.Close() }()
	raw, err := io.ReadAll(io.LimitReader(resp.Body, 1<<20))
	if err == nil && resp.StatusCode/100 != 2 {
		err = fmt.Errorf("%s %s: %d %s", req.Method, req.URL.Path, resp.StatusCode, bytes.TrimSpace(raw))
	}
	return raw, resp.StatusCode, err
}

// ready reports whether every replica answers /readyz with 200.
func (s *stack) ready(ctx context.Context) error {
	for _, r := range append(append([]replica{}, s.agentgw...), s.gw...) {
		req, _ := http.NewRequestWithContext(ctx, http.MethodGet, r.url+"/readyz", nil)
		if _, _, err := s.do(req); err != nil {
			return fmt.Errorf("%s: %w", r.name, err)
		}
	}
	return nil
}
