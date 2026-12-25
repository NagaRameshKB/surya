//go:build integration

package integration

import (
	"context"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/http/httptest"
	"os"
	"strings"
	"sync"
	"testing"

	"go.temporal.io/api/workflowservice/v1"
	"go.temporal.io/sdk/client"
	"go.temporal.io/sdk/testsuite"

	"github.com/NagaRameshKB/surya/internal/agentgw"
	"github.com/NagaRameshKB/surya/internal/authn"
	"github.com/NagaRameshKB/surya/internal/killswitch/kstest"
	"github.com/NagaRameshKB/surya/internal/llmgw"
	"github.com/NagaRameshKB/surya/internal/orchestrator"
	"github.com/NagaRameshKB/surya/internal/orchestrator/quarantine"
	"github.com/NagaRameshKB/surya/internal/registry/signing"
	"github.com/NagaRameshKB/surya/internal/release/bundle"
	"github.com/NagaRameshKB/surya/internal/release/eval"
	"github.com/NagaRameshKB/surya/internal/release/github"
	"github.com/NagaRameshKB/surya/internal/testoidc"
	"github.com/NagaRameshKB/surya/internal/testpg"
)

const (
	ghRepoID  = 9001
	ghRepo    = "acme/agents"
	ghSecret  = "integration-webhook-secret-0123456789abcdef"
	ghAud     = "surya-release"
	packPath  = "domain-packs/core-ops-demo"
	releaseWF = ".github/workflows/release.yaml"
)

// evalBridge is the Temporal client: it records started eval runs; the test executes them
// in a fresh test environment with the gateway's registered workers.
type evalBridge struct{ evals []eval.Input }

func (b *evalBridge) ExecuteWorkflow(_ context.Context, _ client.StartWorkflowOptions, _ any, args ...any) (client.WorkflowRun, error) {
	if in, ok := args[0].(eval.Input); ok {
		b.evals = append(b.evals, in)
	}
	return nil, nil
}

func (b *evalBridge) CancelWorkflow(context.Context, string, string) error { return nil }

func (b *evalBridge) DescribeWorkflowExecution(context.Context, string, string) (*workflowservice.DescribeWorkflowExecutionResponse, error) {
	return nil, errors.New("workflow not found")
}

func (b *evalBridge) SignalWorkflow(context.Context, string, string, string, any) error { return nil }

// goalLLM plans a read for every goal and a restart only when asked to fix something.
type goalLLM struct{ mu sync.Mutex }

func (g *goalLLM) Invoke(_ context.Context, c llmgw.Call, _ func(llmgw.Chunk) error) (llmgw.Result, error) {
	g.mu.Lock()
	defer g.mu.Unlock()
	if c.Agent == quarantine.Agent {
		return llmgw.Result{Response: llmgw.Response{Content: `{"summary":"checkout cpu 41%","facts":["cpu=41%"]}`}}, nil
	}
	u := c.Messages[0].Content
	out := "checkout cpu is 41%"
	switch {
	case strings.Contains(u, "Available tools") && strings.Contains(u, "fix"):
		out = `{"steps":[{"tool":"demo-ops/read_metrics","arguments":{"service":"checkout"}},` +
			`{"tool":"demo-ops/restart_service","arguments":{"service":"checkout"}}]}`
	case strings.Contains(u, "Available tools"):
		out = `{"steps":[{"tool":"demo-ops/read_metrics","arguments":{"service":"checkout"}}]}`
	case strings.HasPrefix(u, "Draft answer:"):
		out = `["What is the checkout cpu?"]`
	}
	return llmgw.Result{Response: llmgw.Response{Content: out}, PromptSHA256: pinnedSHA}, nil
}

type releaseSlice struct {
	t        *testing.T
	db       *testpg.DB
	tid      string
	devID    string
	upURL    string
	is       *testoidc.Issuer
	srv      *httptest.Server
	bridge   *evalBridge
	register func(*testsuite.TestWorkflowEnvironment)
	keys     signing.Keyring
	upCalls  *[]string
}

func newReleaseSlice(t *testing.T) *releaseSlice {
	t.Helper()
	ctx := context.Background()
	db := testpg.New(t)
	tid, envs := db.Seed(t, "acme", map[string]string{"dev": "dev"})
	var mu sync.Mutex
	calls := []string{}
	up := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		body, _ := io.ReadAll(r.Body)
		mu.Lock()
		calls = append(calls, string(body))
		mu.Unlock()
		fmt.Fprint(w, `{"jsonrpc":"2.0","id":1,"result":{"resultType":"complete","content":[{"type":"text","text":"cpu=41%"}]}}`)
	}))
	t.Cleanup(up.Close)
	relKey, err := signing.GenerateKey(signing.HybridMLDSA65) // the release key is post-quantum (issue 10)
	if err != nil {
		t.Fatal(err)
	}
	raw, err := os.ReadFile("../../deploy/agentgw/agentgw.example.yaml")
	if err != nil {
		t.Fatal(err)
	}
	cfg, err := agentgw.Parse([]byte(strings.Replace(string(raw), "AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA=",
		relKey.Public().String(), 1)))
	if err != nil {
		t.Fatal(err)
	}
	rig := kstest.Start(t, nil)
	rel := cfg.Release
	plane := withPlane(&cfg, rig, base64.StdEncoding.EncodeToString(make([]byte, 32)))
	cfg.Release, cfg.A2A = rel, nil
	getenv := func(k string) string {
		switch k {
		case "SURYA_RELEASE_KEY":
			return relKey.Seed()
		case "SURYA_GH_SECRET":
			return ghSecret
		}
		return plane(k)
	}
	is := testoidc.New(t)
	v, err := authn.New(ctx, authn.Config{IssuerURL: is.URL, Audience: "surya-agentgw"})
	if err != nil {
		t.Fatal(err)
	}
	actions, err := github.NewVerifier(ctx, is.URL, ghAud) // the test IdP plays GitHub Actions
	if err != nil {
		t.Fatal(err)
	}
	s := &releaseSlice{t: t, db: db, tid: tid, devID: envs["dev"], upURL: up.URL, is: is, bridge: &evalBridge{}, upCalls: &calls}
	var acts *orchestrator.Activities
	var evalActs *eval.Activities
	d := agentgw.Deps{
		DB: db.App, Authn: v.Middleware, Upstream: up.Client(), LLM: &goalLLM{}, Getenv: getenv,
		Runs: &orchestrator.Runs{C: s.bridge}, Plane: rig.Plane, Prompts: pinnedPrompts{}, Actions: actions,
		Worker: func(a *orchestrator.Activities) { acts = a }, EvalWorker: func(a *eval.Activities) { evalActs = a },
	}
	b, err := agentgw.Build(ctx, cfg, d)
	if err != nil {
		t.Fatal(err)
	}
	s.register = func(env *testsuite.TestWorkflowEnvironment) {
		orchestrator.Register(env, orchestrator.Workflows{}, acts)
		eval.Register(env, evalActs)
	}
	s.keys = b.Release.Trusted
	s.srv = httptest.NewServer(b.Handler)
	t.Cleanup(s.srv.Close)
	return s
}

// call sends an authenticated request as sub in env (id, kind) with roles and acr.
func (s *releaseSlice) call(method, path, env, kind, sub, acr, body string, roles ...string) (int, map[string]any) {
	s.t.Helper()
	tok := s.is.Token(s.t, "surya-agentgw", map[string]any{
		"sub": sub, "surya_tenant": s.tid, "surya_env": env, "surya_env_kind": kind, "surya_roles": roles, "acr": acr,
	})
	return s.do(method, path, body, map[string]string{"Authorization": "Bearer " + tok})
}

func (s *releaseSlice) do(method, path, body string, hdr map[string]string) (int, map[string]any) {
	s.t.Helper()
	req, _ := http.NewRequest(method, s.srv.URL+path, strings.NewReader(body))
	for k, v := range hdr {
		req.Header.Set(k, v)
	}
	resp, err := http.DefaultClient.Do(req)
	if err != nil {
		s.t.Fatal(err)
	}
	defer resp.Body.Close()
	var out map[string]any
	_ = json.NewDecoder(resp.Body).Decode(&out)
	return resp.StatusCode, out
}

// bundleFor builds the reference pack at commit with the given prompt, pointing its tools at
// the test MCP server (an edit like any developer's, still covered by CODEOWNERS).
func (s *releaseSlice) bundleFor(commit, prompt string) []byte {
	s.t.Helper()
	return s.bundleWith(commit, func(files map[string][]byte) { files["prompts/triage.md"] = []byte(prompt) })
}

// bundleWith is bundleFor with any edit of the pack's files.
func (s *releaseSlice) bundleWith(commit string, edit func(map[string][]byte)) []byte {
	s.t.Helper()
	files, err := bundle.FromRepo(os.DirFS("../.."), packPath)
	if err != nil {
		s.t.Fatal(err)
	}
	for _, f := range []string{"tools/read-metrics.yaml", "tools/restart-service.yaml"} {
		files[f] = []byte(strings.Replace(string(files[f]), "https://mcp.demo-ops.internal/mcp", s.upURL+"/mcp", 1))
	}
	edit(files)
	b, err := bundle.New(ghRepoID, ghRepo, commit, packPath, files)
	if err != nil {
		s.t.Fatal(err)
	}
	raw, err := b.Encode()
	if err != nil {
		s.t.Fatal(err)
	}
	return raw
}

// actionsToken is what GitHub Actions would mint for the release job at commit.
func (s *releaseSlice) actionsToken(commit string, edit func(map[string]any)) string {
	c := map[string]any{
		"sub": "repo:" + ghRepo + ":ref:refs/heads/main", "repository": ghRepo, "repository_id": fmt.Sprint(ghRepoID),
		"ref": "refs/heads/main", "ref_type": "branch", "ref_protected": "true", "sha": commit, "event_name": "push",
		"job_workflow_ref": ghRepo + "/" + releaseWF + "@refs/heads/main", "run_id": "1234",
	}
	if edit != nil {
		edit(c)
	}
	return s.is.Token(s.t, ghAud, c)
}

var deliverySeq int

func (s *releaseSlice) webhook(binding, commit string) int {
	s.t.Helper()
	body := fmt.Sprintf(`{"ref":"refs/heads/main","after":%q,"repository":{"id":%d,"full_name":%q}}`, commit, ghRepoID, ghRepo)
	deliverySeq++
	code, _ := s.do("POST", "/v1/github/webhooks/"+s.tid+"/"+binding, body, map[string]string{
		"X-GitHub-Event": "push", "X-GitHub-Delivery": fmt.Sprintf("00000000-0000-4000-8000-%012d", deliverySeq),
		"X-Hub-Signature-256": github.Sign([]byte(ghSecret), []byte(body)),
	})
	return code
}
