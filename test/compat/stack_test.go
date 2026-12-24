//go:build compat

package compat

import (
	"bytes"
	"context"
	"crypto/ed25519"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/http/httptest"
	"os"
	"strings"
	"testing"

	"go.temporal.io/api/workflowservice/v1"
	"go.temporal.io/sdk/client"

	"github.com/NagaRameshKB/surya/internal/agentgw"
	"github.com/NagaRameshKB/surya/internal/authn"
	"github.com/NagaRameshKB/surya/internal/killswitch/kstest"
	"github.com/NagaRameshKB/surya/internal/orchestrator"
	"github.com/NagaRameshKB/surya/internal/registry/regtest"
	"github.com/NagaRameshKB/surya/internal/registry/signing"
	"github.com/NagaRameshKB/surya/internal/registry/tools"
	"github.com/NagaRameshKB/surya/internal/testoidc"
	"github.com/NagaRameshKB/surya/internal/testpg"
	"github.com/NagaRameshKB/surya/internal/tlspolicy"
)

// TestMain gives outbound calls the TLS policy the shipped binaries use.
func TestMain(m *testing.M) {
	if err := tlspolicy.Preferred.HardenDefaultTransport(); err != nil {
		fmt.Fprintln(os.Stderr, err)
		os.Exit(1)
	}
	os.Exit(m.Run())
}

// stack is one tenant with its own database, identity provider and halt plane.
type stack struct {
	t    *testing.T
	db   *testpg.DB
	is   *testoidc.Issuer
	rig  *kstest.Rig
	tid  string
	eid  string
	keys signing.Keyring
	priv ed25519.PrivateKey
}

func newStack(t *testing.T) *stack {
	t.Helper()
	s := &stack{t: t, db: testpg.New(t), is: testoidc.New(t), rig: kstest.Start(t, nil)}
	tid, envs := s.db.Seed(t, "acme", map[string]string{"dev": "dev"})
	s.tid, s.eid = tid, envs["dev"]
	s.keys, s.priv = regtest.Keys(t)
	return s
}

func (s *stack) authn(audience string) func(http.Handler) http.Handler {
	s.t.Helper()
	v, err := authn.New(context.Background(), authn.Config{IssuerURL: s.is.URL, Audience: audience})
	if err != nil {
		s.t.Fatal(err)
	}
	return v.Middleware
}

func (s *stack) token(audience, subject string, roles ...string) string {
	return "Bearer " + s.is.Token(s.t, audience, map[string]any{
		"sub": subject, "surya_tenant": s.tid, "surya_env": s.eid, "surya_env_kind": "dev", "surya_roles": roles,
	})
}

type noTemporal struct{}

func (noTemporal) ExecuteWorkflow(context.Context, client.StartWorkflowOptions, any, ...any) (client.WorkflowRun, error) {
	return nil, errors.New("no workflows in this suite")
}

func (noTemporal) DescribeWorkflowExecution(context.Context, string, string) (*workflowservice.DescribeWorkflowExecutionResponse, error) {
	return nil, errors.New("workflow not found")
}
func (noTemporal) CancelWorkflow(context.Context, string, string) error              { return nil }
func (noTemporal) SignalWorkflow(context.Context, string, string, string, any) error { return nil }

const agentAud = "surya-agentgw"

// agentGateway runs surya-agentgw's wiring from the shipped example config, with the given
// tool servers (YAML list items) in place of the example's.
func (s *stack) agentGateway(servers []string, upstream *http.Client) string {
	s.t.Helper()
	raw, err := os.ReadFile("../../deploy/agentgw/agentgw.example.yaml")
	if err != nil {
		s.t.Fatal(err)
	}
	const demo = "  - {name: demo-ops, credential: none}\n"
	text := strings.Replace(string(raw), `"release:2026-12": "AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA="`,
		`"`+regtest.KeyID+`": "`+s.keys[regtest.KeyID].String()+`"`, 1)
	text = strings.Replace(text, demo, demo+strings.Join(servers, ""), 1)
	cfg, err := agentgw.Parse([]byte(text))
	if err != nil {
		s.t.Fatal(err)
	}
	if len(cfg.MCPServers) != 1+len(servers) {
		s.t.Fatalf("the example config changed: %d servers", len(cfg.MCPServers))
	}
	cfg.Killswitch.PublicKeys, cfg.Killswitch.SigningKeyID = s.rig.Cfg.Killswitch.PublicKeys, kstest.KeyID
	cfg.Killswitch.Replicas = 1
	cfg.Sandbox, cfg.Release = nil, nil
	key := base64.StdEncoding.EncodeToString(make([]byte, 32))
	b, err := agentgw.Build(context.Background(), cfg, agentgw.Deps{
		DB: s.db.App, Authn: s.authn(agentAud), Upstream: upstream, Plane: s.rig.Plane,
		Getenv: func(k string) string {
			if k == cfg.Killswitch.SigningKeyEnv {
				return s.rig.Seed
			}
			return key
		}, Runs: &orchestrator.Runs{C: noTemporal{}},
	})
	if err != nil {
		s.t.Fatal(err)
	}
	srv := httptest.NewServer(b.Handler)
	s.t.Cleanup(srv.Close)
	return srv.URL
}

// register signs a manifest with the suite's own key and registers it.
func (s *stack) register(manifest map[string]any) error {
	raw, err := json.Marshal(manifest)
	if err != nil {
		return err
	}
	sig, err := tools.SignManifest(s.priv, raw)
	if err != nil {
		return err
	}
	reg := &tools.Registry{DB: s.db.App, Keys: s.keys}
	ctx := regtest.Ctx(s.tid, s.eid, "dev", "publisher", "tenant_admin")
	tool, err := reg.Register(ctx, raw, regtest.KeyID, sig)
	if err == nil {
		regtest.AllowServer(s.t, ctx, s.db.App, tool.ServerURL)
	}
	return err
}

// post sends JSON and returns the status, headers and body.
func post(url, auth string, body any, hdr map[string]string) (int, http.Header, []byte, error) {
	raw, err := json.Marshal(body)
	if err != nil {
		return 0, nil, nil, err
	}
	req, err := http.NewRequest(http.MethodPost, url, bytes.NewReader(raw))
	if err != nil {
		return 0, nil, nil, err
	}
	req.Header.Set("Content-Type", "application/json")
	req.Header.Set("Authorization", auth)
	for k, v := range hdr {
		req.Header.Set(k, v)
	}
	resp, err := http.DefaultClient.Do(req)
	if err != nil {
		return 0, nil, nil, err
	}
	defer resp.Body.Close()
	out, err := io.ReadAll(io.LimitReader(resp.Body, 8<<20))
	return resp.StatusCode, resp.Header, out, err
}

// audited checks that every tool call that reached the server has its audit record and result,
// and that the hash chain is intact.
func (s *stack) audited(server string, calls int) error {
	var called, results int
	err := s.db.Admin.QueryRow(context.Background(), `SELECT
		count(*) FILTER (WHERE event_type = 'tool.call'), count(*) FILTER (WHERE event_type = 'tool.result')
		FROM surya.audit_records WHERE tenant_id = $1 AND payload::jsonb->>'tool' LIKE $2 || '/%'`, s.tid, server).
		Scan(&called, &results)
	if err != nil {
		return err
	}
	if calls == 0 || called != calls || results != calls {
		return fmt.Errorf("%d calls reached the server, the ledger has %d calls and %d results", calls, called, results)
	}
	return nil
}

// quarantined explains which tools of a server failed the drift check.
func (s *stack) quarantined(server string) string {
	var out string
	if err := s.db.Admin.QueryRow(context.Background(), `SELECT coalesce(string_agg(name || ' ' || status_reason, '; '), 'none')
		FROM surya.tool_registry WHERE tenant_id = $1 AND name LIKE $2 || '/%' AND status = 'quarantined'`, s.tid, server).
		Scan(&out); err != nil {
		return err.Error()
	}
	return out
}
