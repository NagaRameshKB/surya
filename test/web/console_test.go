//go:build web

// Package web drives the built console in headless Chromium against a real surya-agentgw
// (PostgreSQL, OIDC code flow with PKCE, kill-switch plane): the browser end of Rule 19.
package web

import (
	"context"
	"crypto/ed25519"
	"encoding/base64"
	"errors"
	"net"
	"net/http"
	"os"
	"os/exec"
	"strings"
	"testing"
	"time"

	"go.temporal.io/api/workflowservice/v1"
	"go.temporal.io/sdk/client"

	"github.com/NagaRameshKB/surya/contracts"
	"github.com/NagaRameshKB/surya/internal/agentgw"
	"github.com/NagaRameshKB/surya/internal/audit"
	"github.com/NagaRameshKB/surya/internal/authn"
	"github.com/NagaRameshKB/surya/internal/killswitch/kstest"
	"github.com/NagaRameshKB/surya/internal/orchestrator"
	"github.com/NagaRameshKB/surya/internal/registry/agents"
	"github.com/NagaRameshKB/surya/internal/registry/regtest"
	"github.com/NagaRameshKB/surya/internal/registry/tools"
	"github.com/NagaRameshKB/surya/internal/telemetry"
	"github.com/NagaRameshKB/surya/internal/tenancy"
	"github.com/NagaRameshKB/surya/internal/testoidc"
	"github.com/NagaRameshKB/surya/internal/testpg"
)

const aud = "surya-agentgw"

type noTemporal struct{ client.Client }

func (noTemporal) SignalWorkflow(context.Context, string, string, string, any) error { return nil }
func (noTemporal) DescribeWorkflowExecution(context.Context, string, string) (*workflowservice.DescribeWorkflowExecutionResponse, error) {
	return nil, errors.New("workflow not found")
}

func TestConsoleInBrowser(t *testing.T) {
	ctx := context.Background()
	db := testpg.New(t)
	tid, envs := db.Seed(t, "acme", map[string]string{"dev": "dev"})
	dev := envs["dev"]
	keys, priv := regtest.Keys(t)
	reg := &tools.Registry{DB: db.App, Keys: keys}
	for _, f := range []string{"read-metrics", "restart-service"} {
		regtest.Register(t, regtest.Ctx(tid, dev, "dev", "pub"), reg, priv, f, nil)
	}
	regtest.RegisterAgent(t, regtest.Ctx(tid, dev, "dev", "pub"), &agents.Registry{DB: db.App, Keys: keys}, priv, "payments", `{
		"apiVersion":"surya.dev/v1","kind":"Agent","name":"refund-assistant","runtime":"external",
		"purpose":"Proposes refunds under human approval.",
		"owner":{"team":"payments","contact":"pay@example.com","operators":["u-1"]},
		"tools":[{"tool":"pay/refund","force_hitl":true}],"local_tools":["calculate_tax"],
		"budget":{"monthly_limit_micro_usd":200000000,"per_run_limit_micro_usd":2000000},
		"limits":{"max_run_minutes":60,"max_tool_calls":200},
		"artifact":{"version":"v1.4.0","review_url":"https://github.com/acme/refunds/pull/88"}}`)
	for typ, payload := range map[string]map[string]any{ // a login nobody registered
		"tool.call": {"tool": "demo-ops/read_metrics"}, "run.register": {"agent": `<img src=x onerror="window.__xss=1">`},
	} {
		if err := (audit.Recorder{DB: db.App}).Record(regtest.Ctx(tid, dev, "dev", "nightly-bot", "agent_client"), audit.Event{Type: typ, Payload: payload}); err != nil {
			t.Fatal(err)
		}
	}
	raw, err := os.ReadFile("../../deploy/agentgw/agentgw.example.yaml")
	if err != nil {
		t.Fatal(err)
	}
	cfg, err := agentgw.Parse([]byte(strings.Replace(string(raw), `"release:2026-12": "AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA="`,
		`"`+regtest.KeyID+`": "`+keys[regtest.KeyID].String()+`"`, 1)))
	if err != nil {
		t.Fatal(err)
	}
	is := testoidc.New(t)
	login := map[string]any{
		"sub": "bob", "surya_tenant": tid, "surya_env": dev, "surya_env_kind": "dev",
		"surya_roles": []string{"viewer", "hitl_reviewer", "operator", "tenant_admin"},
	}
	is.EnableCodeFlow(t, "surya-console", aud, login)
	v, err := authn.New(ctx, authn.Config{IssuerURL: is.URL, Audience: aud})
	if err != nil {
		t.Fatal(err)
	}
	rig := kstest.Start(t, nil)
	cfg.Killswitch.PublicKeys, cfg.Killswitch.SigningKeyID, cfg.Killswitch.Replicas = rig.Cfg.Killswitch.PublicKeys, kstest.KeyID, 1
	cfg.Sandbox, cfg.Release, cfg.A2A = nil, nil, nil
	cfg.OIDC.Issuer = is.URL
	seed := base64.StdEncoding.EncodeToString(make([]byte, ed25519.SeedSize))
	b, err := agentgw.Build(ctx, cfg, agentgw.Deps{
		DB: db.App, Authn: v.Middleware, Plane: rig.Plane, ConsoleUI: os.DirFS("../../web/dist"),
		Getenv: func(k string) string {
			if k == cfg.Killswitch.SigningKeyEnv {
				return rig.Seed
			}
			return seed
		}, Runs: &orchestrator.Runs{C: noTemporal{}},
	})
	if err != nil {
		t.Fatal(err)
	}
	seedRun(t, db, tid, dev, b)
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	is.AllowRedirect("http://" + ln.Addr().String() + "/console/callback")
	srv := &http.Server{Handler: b.Handler, ReadHeaderTimeout: 5 * time.Second}
	go func() { _ = srv.Serve(ln) }()
	t.Cleanup(func() { _ = srv.Close() })

	cmd := exec.Command("node", "e2e.mjs", "http://"+ln.Addr().String())
	cmd.Env = append(os.Environ(), "NODE_PATH=../../web/node_modules")
	out, err := cmd.CombinedOutput()
	t.Logf("browser:\n%s", out)
	if err != nil {
		t.Fatalf("browser e2e failed: %v", err)
	}
	checkEdits(t, db)
	// The browser's decision went through the real policy and ledger.
	var status, decidedBy string
	if err := db.Admin.QueryRow(ctx, `SELECT status, decided_by FROM surya.hitl_approvals`).Scan(&status, &decidedBy); err != nil ||
		status != "approved" || decidedBy != "bob" {
		t.Fatalf("approval after browser decision: %s %s %v", status, decidedBy, err)
	}
}

// checkEdits checks what the browser left behind: a record that a release accepts, and
// the environment with only the edited settings changed.
func checkEdits(t *testing.T, db *testpg.DB) {
	t.Helper()
	raw, err := os.ReadFile("../../build/web-e2e/record.yaml")
	if err != nil {
		t.Fatal(err)
	}
	if _, err := contracts.ValidateYAML(contracts.SchemaAgent, raw); err != nil {
		t.Errorf("the form wrote a record that agent.v1 refuses: %v\n%s", err, raw)
	}
	var perRun int64
	var profile, registration string
	if err := db.Admin.QueryRow(context.Background(), `SELECT per_run_budget_micro_usd, policy_profile, agent_registration FROM surya.environments WHERE name = 'dev'`).Scan(&perRun, &profile, &registration); err != nil {
		t.Fatal(err)
	}
	if perRun != 3_000_000 || profile != "default" || registration != "report" {
		t.Errorf("environment %d %s %s", perRun, profile, registration)
	}
}

// seedRun records a run the way the orchestrator does: read model, decision traces (one of
// them a quarantine verdict) and a pending approval for its proposed write.
func seedRun(t *testing.T, db *testpg.DB, tid, env string, b *agentgw.Built) {
	t.Helper()
	ctx := context.Background()
	if _, err := db.Admin.Exec(ctx, `INSERT INTO surya.agent_runs (tenant_id, environment_id, id, agent, requested_by,
		state, step, plan, proposed, sentinel_score) VALUES ($1, $2, 'run-42', 'triage', 'alice', 'TASK_STATE_WORKING',
		'demo-ops/restart_service', '["demo-ops/read_metrics","demo-ops/restart_service"]', '["demo-ops/restart_service"]', 0.7)`,
		tid, env); err != nil {
		t.Fatal(err)
	}
	worker := tenancy.WithPrincipal(ctx, tenancy.Principal{
		Issuer: "https://idp", Subject: "agent:triage",
		TenantID: tid, EnvironmentID: env, EnvKind: "dev", Roles: []string{"agent_runtime"},
	})
	for _, d := range []telemetry.Decision{
		{
			Kind: telemetry.KindPlan, Summary: "checkout latency high; metrics first, then restart (ask alice@example.com)",
			Options: []string{"demo-ops/read_metrics", "demo-ops/restart_service"}, Action: "demo-ops/read_metrics -> demo-ops/restart_service",
			Confidence: 0.8, Checks: []telemetry.Check{{Name: "prompt_signature", Passed: true}},
		},
		{
			Kind: telemetry.KindTool, Summary: "tool call through mcpgw", Action: "demo-ops/read_metrics",
			Checks: []telemetry.Check{{Name: "gateway", Passed: true}, {Name: "hitl", Passed: true}},
		},
		{
			Kind: telemetry.KindGuard, Summary: "Tier-B guard at tool_output", Options: []string{"allow", "flag", "quarantine"},
			Action: "quarantine", Confidence: 0.3, Checks: []telemetry.Check{{Name: "intent_sentinel", Passed: false, Detail: "score 0.70 exfiltration"}},
		},
		{Kind: telemetry.KindAnswer, Summary: `<script>window.__xss=1</script>`, Action: `<img src=x onerror="window.__xss=2">`},
	} {
		d.RunID, d.Agent = "run-42", "triage"
		if _, err := b.Traces.Record(worker, d); err != nil {
			t.Fatal(err)
		}
	}
	if _, err := b.HITL.Request(worker, "demo-ops", "demo-ops/restart_service", strings.Repeat("a", 64), "alice", "run-42",
		[]byte(`{"service":"checkout","notify":"oncall@example.com","note":"<img src=x onerror=window.__xss=3>"}`)); err != nil {
		t.Fatal(err)
	}
}
