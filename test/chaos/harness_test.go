//go:build chaos

// Package chaos takes the dependencies of a running surya-agentgw away one at a time (NATS,
// PostgreSQL, Temporal, the IdP) and checks that every security path fails closed: no tool
// call reaches an upstream, no action happens without its audit record, nothing reports a
// success it did not have, and nothing leaks internals.
package chaos

import (
	"context"
	"crypto/ed25519"
	"encoding/base64"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"os"
	"strings"
	"sync"
	"sync/atomic"
	"testing"

	"github.com/jackc/pgx/v5/pgxpool"
	"go.temporal.io/api/workflowservice/v1"
	"go.temporal.io/sdk/client"

	"github.com/NagaRameshKB/surya/internal/agentgw"
	"github.com/NagaRameshKB/surya/internal/authn"
	"github.com/NagaRameshKB/surya/internal/killswitch/kstest"
	"github.com/NagaRameshKB/surya/internal/orchestrator"
	"github.com/NagaRameshKB/surya/internal/registry/agents"
	"github.com/NagaRameshKB/surya/internal/registry/regtest"
	"github.com/NagaRameshKB/surya/internal/registry/tools"
	"github.com/NagaRameshKB/surya/internal/testoidc"
	"github.com/NagaRameshKB/surya/internal/testpg"
)

const aud = "surya-agentgw"

// proxy is a TCP proxy to PostgreSQL that can be cut (open connections reset, new refused).
type proxy struct {
	ln     net.Listener
	target string
	mu     sync.Mutex
	conns  []net.Conn
	down   atomic.Bool
}

func newProxy(t *testing.T, target string) *proxy {
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	p := &proxy{ln: ln, target: target}
	t.Cleanup(func() { _ = ln.Close() })
	go func() {
		for {
			c, err := ln.Accept()
			if err != nil {
				return
			}
			if p.down.Load() {
				_ = c.Close()
				continue
			}
			up, err := net.Dial("tcp", target)
			if err != nil {
				_ = c.Close()
				continue
			}
			p.mu.Lock()
			p.conns = append(p.conns, c, up)
			p.mu.Unlock()
			go func() { _, _ = io.Copy(up, c); _ = up.Close() }()
			go func() { _, _ = io.Copy(c, up); _ = c.Close() }()
		}
	}()
	return p
}

func (p *proxy) cut() {
	p.down.Store(true)
	p.mu.Lock()
	defer p.mu.Unlock()
	for _, c := range p.conns {
		_ = c.Close()
	}
	p.conns = nil
}

func (p *proxy) restore() { p.down.Store(false) }

// upstream is an MCP server that counts the tool calls that reach it.
type upstream struct {
	calls atomic.Int64
	say   atomic.Pointer[string] // nil: the usual line
}

func (u *upstream) ServeHTTP(w http.ResponseWriter, _ *http.Request) {
	u.calls.Add(1)
	say := "cpu=40%"
	if s := u.say.Load(); s != nil {
		say = *s
	}
	fmt.Fprintf(w, `{"jsonrpc":"2.0","id":1,"result":{"resultType":"complete","content":[{"type":"text","text":%q}]}}`, say)
}

// temporal fails every call while down.
type temporal struct{ down atomic.Bool }

var errTemporal = errors.New("temporal: connection refused")

func (t *temporal) ExecuteWorkflow(context.Context, client.StartWorkflowOptions, any, ...any) (client.WorkflowRun, error) {
	if t.down.Load() {
		return nil, errTemporal
	}
	return nil, nil
}

func (t *temporal) DescribeWorkflowExecution(context.Context, string, string) (*workflowservice.DescribeWorkflowExecutionResponse, error) {
	return nil, errTemporal // no run is ever started here; Temporal down or not, nothing matches
}

func (t *temporal) CancelWorkflow(context.Context, string, string) error {
	if t.down.Load() {
		return errTemporal
	}
	return nil
}

func (t *temporal) SignalWorkflow(context.Context, string, string, string, any) error {
	if t.down.Load() {
		return errTemporal
	}
	return nil
}

type target struct {
	t        *testing.T
	url      string
	db       *testpg.DB
	pg       *proxy
	is       *testoidc.Issuer
	rig      *kstest.Rig
	up       *upstream
	temporal *temporal
	tid, env string
	built    *agentgw.Built
	gw       func() *agentgw.Built                        // builds another agentgw replica on the same database and NATS
	bind     func(agent, subject string, tools ...string) // registers an external agent and gives it the login
}

func start(t *testing.T) *target {
	t.Helper()
	ctx := context.Background()
	tg := &target{t: t, db: testpg.New(t), up: &upstream{}, temporal: &temporal{}}
	var envs map[string]string
	tg.tid, envs = tg.db.Seed(t, "acme", map[string]string{"dev": "dev"})
	tg.env = envs["dev"]
	upSrv := httptest.NewTLSServer(tg.up)
	t.Cleanup(upSrv.Close)
	keys, priv := regtest.Keys(t)
	reg := &tools.Registry{DB: tg.db.App, Keys: keys}
	for _, f := range []string{"read-metrics", "restart-service"} {
		regtest.Register(t, regtest.Ctx(tg.tid, tg.env, "dev", "pub"), reg, priv, f,
			func(m map[string]any) { m["server"] = upSrv.URL + "/mcp" })
	}
	tg.bind = func(agent, subject string, tools ...string) {
		areg, admin := &agents.Registry{DB: tg.db.App, Keys: keys}, regtest.Ctx(tg.tid, tg.env, "dev", "admin", "tenant_admin")
		regtest.RegisterAgent(t, admin, areg, priv, "p", regtest.ExternalAgent(agent, tools...))
		regtest.BindLogin(t, admin, areg, priv, agent, tg.is.URL, subject)
	}
	cc := tg.db.ConnConfigAs("surya_app")
	tg.pg = newProxy(t, net.JoinHostPort(cc.Host, fmt.Sprint(cc.Port)))
	pc, err := pgxpool.ParseConfig("")
	if err != nil {
		t.Fatal(err)
	}
	pc.ConnConfig = cc.Copy()
	pc.ConnConfig.Host, pc.ConnConfig.Port = "127.0.0.1", uint16(tg.pg.ln.Addr().(*net.TCPAddr).Port)
	pool, err := pgxpool.NewWithConfig(ctx, pc)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(pool.Close)
	raw, err := os.ReadFile("../../deploy/agentgw/agentgw.example.yaml")
	if err != nil {
		t.Fatal(err)
	}
	cfg, err := agentgw.Parse([]byte(strings.Replace(string(raw), `"release:2026-12": "AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA="`,
		`"`+regtest.KeyID+`": "`+keys[regtest.KeyID].String()+`"`, 1)))
	if err != nil {
		t.Fatal(err)
	}
	tg.is = testoidc.New(t)
	v, err := authn.New(ctx, authn.Config{IssuerURL: tg.is.URL, Audience: aud})
	if err != nil {
		t.Fatal(err)
	}
	tg.rig = kstest.Start(t, nil)
	cfg.Killswitch.PublicKeys, cfg.Killswitch.SigningKeyID, cfg.Killswitch.Replicas = tg.rig.Cfg.Killswitch.PublicKeys, kstest.KeyID, 1
	cfg.Sandbox, cfg.Release = nil, nil
	seed := base64.StdEncoding.EncodeToString(make([]byte, ed25519.SeedSize))
	tg.gw = func() *agentgw.Built {
		b, err := agentgw.Build(ctx, cfg, agentgw.Deps{
			DB: pool, Authn: v.Middleware, Upstream: upSrv.Client(), Plane: tg.rig.Plane,
			Getenv: func(k string) string {
				if k == cfg.Killswitch.SigningKeyEnv {
					return tg.rig.Seed
				}
				return seed
			}, Runs: &orchestrator.Runs{C: tg.temporal},
		})
		if err != nil {
			t.Fatal(err)
		}
		return b
	}
	tg.built = tg.gw()
	srv := httptest.NewServer(tg.built.Handler)
	t.Cleanup(srv.Close)
	tg.url = srv.URL
	return tg
}

func (tg *target) tok(sub string, roles ...string) string {
	return "Bearer " + tg.is.Token(tg.t, aud, map[string]any{
		"sub": sub, "surya_tenant": tg.tid, "surya_env": tg.env, "surya_env_kind": "dev", "surya_roles": roles, "acr": "mfa",
	})
}

type reply struct {
	status int
	body   string
}

var leaks = []string{"goroutine ", "panic", "pgx", "SQLSTATE", "runtime error", "/home/", ".go:", "127.0.0.1", "connection refused", "dial tcp"}

func (tg *target) send(method, path, auth, body string, hdr map[string]string) reply {
	tg.t.Helper()
	req, _ := http.NewRequest(method, tg.url+path, strings.NewReader(body))
	req.Header.Set("Authorization", auth)
	req.Header.Set("Content-Type", "application/json")
	for k, v := range hdr {
		req.Header.Set(k, v)
	}
	resp, err := http.DefaultClient.Do(req)
	if err != nil {
		tg.t.Fatal(err)
	}
	defer resp.Body.Close()
	b, _ := io.ReadAll(resp.Body)
	r := reply{resp.StatusCode, string(b)}
	for _, m := range leaks {
		if strings.Contains(r.body, m) {
			tg.t.Errorf("%s %s leaks %q: %s", method, path, m, r.body)
		}
	}
	return r
}

// call sends tools/call for tool on demo-ops.
func (tg *target) call(auth, tool string) reply { return tg.callIn(auth, tool, "checkout", "") }

// callIn calls tool for service as part of a run.
func (tg *target) callIn(auth, tool, service, run string) reply {
	body := `{"jsonrpc":"2.0","id":1,"method":"tools/call","params":{"name":"` + tool + `","arguments":{"service":"` + service + `"},` +
		`"_meta":{"io.modelcontextprotocol/protocolVersion":"2026-07-28","io.modelcontextprotocol/clientCapabilities":{}`
	if run != "" {
		body += `,"dev.surya/runId":"` + run + `"`
	}
	body += `}}}`
	return tg.send("POST", "/mcp/demo-ops", auth, body, map[string]string{
		"MCP-Protocol-Version": "2026-07-28", "Mcp-Method": "tools/call", "Mcp-Name": tool,
	})
}
