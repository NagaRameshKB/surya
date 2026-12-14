//go:build integration

package integration

import (
	"context"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"net/http/httptest"
	"os"
	"strings"
	"sync"
	"testing"
	"time"

	"go.temporal.io/api/workflowservice/v1"
	"go.temporal.io/sdk/client"
	"go.temporal.io/sdk/testsuite"

	suryav1 "github.com/NagaRameshKB/surya/gen/go/surya/v1"
	"github.com/NagaRameshKB/surya/internal/agentgw"
	"github.com/NagaRameshKB/surya/internal/audit"
	"github.com/NagaRameshKB/surya/internal/authn"
	"github.com/NagaRameshKB/surya/internal/killswitch/kstest"
	"github.com/NagaRameshKB/surya/internal/llmgw"
	"github.com/NagaRameshKB/surya/internal/orchestrator"
	"github.com/NagaRameshKB/surya/internal/orchestrator/quarantine"
	"github.com/NagaRameshKB/surya/internal/registry/prompts"
	"github.com/NagaRameshKB/surya/internal/registry/regtest"
	"github.com/NagaRameshKB/surya/internal/registry/tools"
	"github.com/NagaRameshKB/surya/internal/testoidc"
	"github.com/NagaRameshKB/surya/internal/testpg"
)

// temporalBridge is the Temporal client as seen by agentgw, backed by the test environment.
type temporalBridge struct {
	env     *testsuite.TestWorkflowEnvironment
	started []*suryav1.AgentRunInput
	cancels chan string // run ids the kill-switch enforcer asked Temporal to cancel
}

func (b *temporalBridge) ExecuteWorkflow(_ context.Context, _ client.StartWorkflowOptions, _ any, args ...any) (client.WorkflowRun, error) {
	b.started = append(b.started, args[0].(*suryav1.AgentRunInput))
	return nil, nil
}

func (b *temporalBridge) DescribeWorkflowExecution(_ context.Context, id, _ string) (*workflowservice.DescribeWorkflowExecutionResponse, error) {
	for _, in := range b.started {
		if in.GetRunId() == id {
			return orchestrator.Described(in), nil
		}
	}
	return nil, errors.New("workflow not found")
}

func (b *temporalBridge) CancelWorkflow(_ context.Context, id, _ string) error {
	b.cancels <- id // the test environment is single-threaded; the test applies it
	return nil
}

func (b *temporalBridge) SignalWorkflow(_ context.Context, _, _, sig string, arg any) error {
	b.env.SignalWorkflow(sig, arg)
	return nil
}

// pinnedSHA is the verified triage prompt the scripted gateway reports; the Tier-B guard
// re-loads it from pinnedPrompts and compares.
const pinnedSHA = "5ca1ab1e5ca1ab1e5ca1ab1e5ca1ab1e5ca1ab1e5ca1ab1e5ca1ab1e5ca1ab1e"

type pinnedPrompts struct{}

func (pinnedPrompts) Load(context.Context, string) (prompts.Prompt, error) {
	return prompts.Prompt{SHA256: pinnedSHA}, nil
}

type scriptedLLM struct{ mu sync.Mutex }

func (s *scriptedLLM) Invoke(_ context.Context, c llmgw.Call, _ func(llmgw.Chunk) error) (llmgw.Result, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	if c.Agent == quarantine.Agent {
		return llmgw.Result{Response: llmgw.Response{Content: `{"summary":"checkout cpu 93%","facts":["cpu=93%"]}`}}, nil
	}
	u := c.Messages[0].Content
	out := "checkout cpu is 93%, restarted after approval"
	switch {
	case strings.Contains(u, "Available tools"):
		out = `{"steps":[{"tool":"demo-ops/read_metrics","arguments":{"service":"checkout"}},` +
			`{"tool":"demo-ops/restart_service","arguments":{"service":"checkout"}}]}`
	case strings.HasPrefix(u, "Draft answer:"):
		out = `["What is the checkout cpu?"]`
	}
	return llmgw.Result{Response: llmgw.Response{Content: out}, PromptSHA256: pinnedSHA}, nil
}

// agentSlice is a running agent gateway over a Temporal test environment and a scripted LLM.
type agentSlice struct {
	db      *testpg.DB
	tid     string
	envs    map[string]string
	env     *testsuite.TestWorkflowEnvironment
	bridge  *temporalBridge
	upCalls func() []string
	call    func(method, path, sub, body string, roles ...string) (int, map[string]any)
}

func newAgentSlice(t *testing.T) *agentSlice {
	t.Helper()
	ctx := context.Background()
	db := testpg.New(t)
	tid, envs := db.Seed(t, "acme", map[string]string{"dev": "dev"})
	var mu sync.Mutex
	var upCalls []string
	up := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		var req struct {
			Method string `json:"method"`
			Params struct {
				Name string          `json:"name"`
				Args json.RawMessage `json:"arguments"`
			} `json:"params"`
		}
		_ = json.NewDecoder(r.Body).Decode(&req)
		if req.Method == "tools/list" {
			fmt.Fprint(w, `{"jsonrpc":"2.0","id":1,"result":{"resultType":"complete","tools":[],"ttlMs":0,"cacheScope":"public"}}`)
			return
		}
		mu.Lock()
		upCalls = append(upCalls, req.Params.Name+string(req.Params.Args))
		mu.Unlock()
		fmt.Fprint(w, `{"jsonrpc":"2.0","id":1,"result":{"resultType":"complete","content":[{"type":"text","text":"cpu=93%"}]}}`)
	}))
	t.Cleanup(up.Close)
	keys, priv := regtest.Keys(t)
	pubB64 := keys[regtest.KeyID].String()
	pubCtx := regtest.Ctx(tid, envs["dev"], "dev", "publisher", "tenant_admin")
	reg := &tools.Registry{DB: db.App, Keys: keys}
	for _, f := range []string{"read-metrics", "restart-service"} {
		regtest.Register(t, pubCtx, reg, priv, f, func(m map[string]any) { m["server"] = up.URL + "/mcp" })
	}

	cfg, err := agentgw.Parse([]byte(strings.NewReplacer(`"release:2026-12": "AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA="`,
		`"`+regtest.KeyID+`": "`+pubB64+`"`).Replace(exampleAgentGW(t))))
	if err != nil {
		t.Fatal(err)
	}
	rig := kstest.Start(t, nil)
	getenv := withPlane(&cfg, rig, base64.StdEncoding.EncodeToString(make([]byte, 32)))
	is := testoidc.New(t)
	v, err := authn.New(ctx, authn.Config{IssuerURL: is.URL, Audience: "surya-agentgw"})
	if err != nil {
		t.Fatal(err)
	}
	var s testsuite.WorkflowTestSuite
	env := s.NewTestWorkflowEnvironment()
	bridge := &temporalBridge{env: env, cancels: make(chan string, 8)}
	d := agentgw.Deps{
		DB: db.App, Authn: v.Middleware, Upstream: up.Client(), LLM: &scriptedLLM{},
		Getenv: getenv, Runs: &orchestrator.Runs{C: bridge}, Plane: rig.Plane, Prompts: pinnedPrompts{},
	}
	wf := orchestrator.Workflows{HITLTimeout: time.Hour}
	d.Worker = func(a *orchestrator.Activities) { orchestrator.Register(env, wf, a) }
	b, err := agentgw.Build(ctx, cfg, d)
	if err != nil {
		t.Fatal(err)
	}
	srv := httptest.NewServer(b.Handler)
	t.Cleanup(srv.Close)
	call := func(method, path, sub, body string, roles ...string) (int, map[string]any) {
		tok := is.Token(t, "surya-agentgw", map[string]any{
			"sub": sub, "surya_tenant": tid, "surya_env": envs["dev"],
			"surya_env_kind": "dev", "surya_roles": roles,
		})
		req, _ := http.NewRequest(method, srv.URL+path, strings.NewReader(body))
		req.Header.Set("Authorization", "Bearer "+tok)
		req.Header.Set("A2A-Version", "1.0")
		resp, err := http.DefaultClient.Do(req)
		if err != nil {
			t.Fatal(err)
		}
		defer resp.Body.Close()
		var out map[string]any
		_ = json.NewDecoder(resp.Body).Decode(&out)
		return resp.StatusCode, out
	}

	return &agentSlice{
		db: db, tid: tid, envs: envs, env: env, bridge: bridge, call: call,
		upCalls: func() []string { mu.Lock(); defer mu.Unlock(); return append([]string(nil), upCalls...) },
	}
}

// TestAgentSlice: A2A peer -> task -> AgentRun -> MCP gateway (registry, policy, audit) ->
// HITL pause -> reviewer approves over HTTP -> signal -> approved write -> verified answer.
func TestAgentSlice(t *testing.T) {
	ctx := context.Background()
	as := newAgentSlice(t)
	db, tid, env, bridge, call := as.db, as.tid, as.env, as.bridge, as.call
	code, out := call("POST", "/message:send", "peer-1",
		`{"message":{"messageId":"m1","role":"ROLE_USER","parts":[{"text":"checkout is slow; fix it"}]}}`, "operator")
	if code != 200 || len(bridge.started) != 1 {
		t.Fatalf("send %d %v", code, out)
	}
	taskID := out["task"].(map[string]any)["id"].(string)
	env.RegisterDelayedCallback(func() {
		var id string
		if err := db.Admin.QueryRow(ctx, `SELECT id::text FROM surya.hitl_approvals WHERE run_id = $1 AND status = 'pending'`,
			taskID).Scan(&id); err != nil {
			t.Errorf("no pending approval: %v", err)
			return
		}
		if c, _ := call("POST", "/v1/approvals/"+id+"/decision", "peer-1", `{"approve":true}`, "hitl_reviewer"); c != 403 {
			t.Errorf("requester approved own run: %d", c)
		}
		if c, o := call("POST", "/v1/approvals/"+id+"/decision", "bob", `{"approve":true,"reason":"INC-42"}`, "hitl_reviewer"); c != 200 {
			t.Errorf("approve %d %v", c, o)
		}
	}, 5*time.Minute)
	env.ExecuteWorkflow(orchestrator.WorkflowName, bridge.started[0])
	var res suryav1.AgentRunResult
	if err := env.GetWorkflowResult(&res); err != nil || res.State != orchestrator.StateCompleted ||
		res.SentinelScore < 0.5 || res.SentinelScore >= 0.8 {
		t.Fatalf("run %+v %v", &res, err)
	}
	if strings.Join(as.upCalls(), "|") != `read_metrics{"service":"checkout"}|restart_service{"service":"checkout"}` {
		t.Fatalf("upstream calls %v", as.upCalls())
	}
	code, got := call("GET", "/tasks/"+taskID, "peer-1", "", "operator")
	if code != 200 || got["status"].(map[string]any)["state"] != "TASK_STATE_COMPLETED" || got["artifacts"] == nil {
		t.Fatalf("task %d %v", code, got)
	}
	if code, _ := call("GET", "/tasks/"+taskID, "peer-2", "", "operator"); code != 404 {
		t.Fatalf("other peer read task: %d", code)
	}
	if _, n, err := audit.VerifyDB(ctx, db.Admin, tid, nil); err != nil || n < 10 {
		t.Fatalf("ledger %d %v", n, err)
	}
	var trail string
	_ = db.Admin.QueryRow(ctx, `SELECT string_agg(event_type, ',' ORDER BY seq) FROM surya.audit_records
		WHERE event_type NOT IN ('tool.registered', 'run.state')`).Scan(&trail)
	// The write after untrusted tool output is an escalation: the sentinel flags the run (forced
	// HITL for every later call), and the score never drops, so later guards flag again.
	want := "a2a.task.created,tool.call,tool.result,sentinel.flag,hitl.requested,hitl.decision," +
		"hitl.consumed,tool.call,tool.result,sentinel.flag,sentinel.flag"
	if trail != want {
		t.Fatalf("audit trail\n got %s\nwant %s", trail, want)
	}
}

func exampleAgentGW(t *testing.T) string {
	t.Helper()
	raw, err := os.ReadFile("../../deploy/agentgw/agentgw.example.yaml")
	if err != nil {
		t.Fatal(err)
	}
	return string(raw)
}

// withPlane points cfg's kill switch at the rig and returns a getenv that serves the rig's
// halt-signing seed and fallback for every other secret.
func withPlane(cfg *agentgw.Config, rig *kstest.Rig, fallback string) func(string) string {
	cfg.Killswitch.PublicKeys, cfg.Killswitch.SigningKeyID = rig.Cfg.Killswitch.PublicKeys, kstest.KeyID
	cfg.Killswitch.Replicas = 1
	cfg.Sandbox, cfg.Release = nil, nil // M5 sections have their own suites (release_test.go)
	return func(k string) string {
		if k == cfg.Killswitch.SigningKeyEnv {
			return rig.Seed
		}
		return fallback
	}
}
