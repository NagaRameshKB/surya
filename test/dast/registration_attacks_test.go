//go:build dast

package dast

import (
	"context"
	"crypto/ed25519"
	"strings"
	"testing"

	"github.com/jackc/pgx/v5"

	"github.com/NagaRameshKB/surya/internal/llmgw/gwconfig"
	"github.com/NagaRameshKB/surya/internal/registry/agents"
	"github.com/NagaRameshKB/surya/internal/registry/regtest"
	"github.com/NagaRameshKB/surya/internal/registry/signing"
	"github.com/NagaRameshKB/surya/internal/tenancy"
)

// Agent registration (docs/design/agent-registration.md, section 5): in a closed environment
// only a registered agent's own login gets through, on every path of both gateways.

func TestUnregisteredAgentsRefusedByModelGateway(t *testing.T) {
	keys, priv := regtest.Keys(t)
	tg := start(t, func(c *gwconfig.Config) {
		c.PromptKeys = map[string]string{regtest.KeyID: keys[regtest.KeyID].String()}
	})
	ids := tg.tenants["acme"]
	reg := &agents.Registry{DB: tg.db.App, Keys: keys}
	admin := regtest.Ctx(ids[0], ids[1], "dev", "admin", "tenant_admin")
	for _, a := range []string{"refunds", "payroll"} {
		regtest.RegisterAgent(t, admin, reg, priv, "p", regtest.ExternalAgent(a, "pay/read"))
		regtest.BindLogin(t, admin, reg, priv, a, tg.is.URL, "svc-"+a)
	}
	tok := func(tenant, sub string, roles ...string) string {
		return tg.token(tenant, roles, map[string]any{"sub": sub})
	}
	run := func(subject string) map[string]string { // a run as surya-agentgw records it
		id := ""
		if err := tg.db.Admin.QueryRow(context.Background(), `INSERT INTO surya.agent_runs (tenant_id, environment_id, id, agent,
			requested_by, state, kind, started_at, updated_at) VALUES ($1, $2, gen_random_uuid(), $4, $3, 'TASK_STATE_WORKING', 'client', now(), now())
			RETURNING id::text`, ids[0], ids[1], subject, strings.TrimPrefix(subject, "svc-")).Scan(&id); err != nil {
			t.Fatal(err)
		}
		return map[string]string{"X-Surya-Run-Id": id}
	}
	mine, stolen := run("svc-refunds"), run("svc-payroll")
	tg.db.RequireRegistration(t, ids[1]) // before acme's first call: a gateway may trust the old setting for 10 s
	before := tg.calls("local-up") + tg.calls("hardened-up")
	for name, c := range map[string]struct {
		token string
		hdr   map[string]string
		want  int
	}{
		"unregistered login":        {tok("acme", "stranger", "agent_client"), nil, 403},
		"claims a registered name":  {tok("acme", "stranger", "agent_client"), map[string]string{"X-Surya-Agent": "refunds"}, 403},
		"a person":                  {tok("acme", "ann", "tenant_admin"), nil, 403},
		"another agent's name":      {tok("acme", "svc-refunds", "agent_client"), map[string]string{"X-Surya-Agent": "payroll"}, 403},
		"no run":                    {tok("acme", "svc-refunds", "agent_client"), nil, 403},
		"another agent's run":       {tok("acme", "svc-refunds", "agent_client"), stolen, 403},
		"extra role on the login":   {tok("acme", "svc-refunds", "agent_client", "operator"), nil, 403},
		"orchestrator role":         {tok("acme", "agent:refunds", "agent_runtime"), nil, 401},
		"orchestrator role as well": {tok("acme", "svc-refunds", "agent_client", "agent_runtime"), nil, 401},
	} {
		if r := tg.chat(c.token, strings.Replace(ask, "France", name, 1), c.hdr); r.status != c.want {
			t.Errorf("%s: %d %s", name, r.status, r.body)
		}
	}
	for fn, want := range map[string]int{"pay__read": 200, "pay__issue": 403, "shell": 403} {
		body := strings.Replace(ask, `"max_tokens"`, `"tools":[{"type":"function","function":{"name":"`+fn+`","parameters":{"type":"object"}}}],"max_tokens"`, 1)
		if r := tg.chat(tok("acme", "svc-refunds", "agent_client"), body, mine); r.status != want {
			t.Errorf("function %s offered: %d %s", fn, r.status, r.body)
		}
		if want == 200 {
			before = tg.calls("local-up") + tg.calls("hardened-up")
		}
	}
	if n := tg.calls("local-up") + tg.calls("hardened-up") - before; n != 0 {
		t.Fatalf("refused callers reached a model %d times", n)
	}
	if r := tg.chat(tok("acme", "svc-refunds", "agent_client"), ask, mine); r.status != 200 {
		t.Fatalf("registered agent refused: %d %s", r.status, r.body)
	}
	if r := tg.chat(tok("acme", "stranger", "agent_client"), ask, nil); r.status != 403 {
		t.Errorf("cached answer served to an unregistered login: %d", r.status)
	}
	if r := tg.chat(tok("globex", "svc-refunds", "agent_client"), ask, nil); r.status != 200 {
		t.Errorf("another tenant's open environment is affected: %d", r.status)
	}
	if _, err := tg.db.Admin.Exec(context.Background(), `UPDATE surya.agent_logins SET agent = 'refunds' WHERE subject = 'svc-payroll'`); err != nil {
		t.Fatal(err)
	}
	if r := tg.chat(tok("acme", "svc-payroll", "agent_client"), ask, nil); r.status != 403 {
		t.Errorf("edited login row accepted: %d", r.status)
	}
}

func TestUnregisteredAgentsRefusedByAgentGateway(t *testing.T) {
	at := startAgent(t)
	at.bind("refunds", "svc-refunds")
	at.db.RequireRegistration(t, at.tenants["acme"][1])
	at.bind("payroll", "svc-payroll")
	list := func(auth string) reply {
		body := `{"jsonrpc":"2.0","id":1,"method":"tools/list","params":{"_meta":{"io.modelcontextprotocol/protocolVersion":"2026-07-28","io.modelcontextprotocol/clientCapabilities":{}}}}`
		return at.send("POST", "/mcp/demo-ops", auth, "application/json", body, map[string]string{"MCP-Protocol-Version": "2026-07-28", "Mcp-Method": "tools/list"})
	}
	before := at.upstreamCalls("read_metrics")
	for name, auth := range map[string]string{
		"unregistered":  at.tok("acme", "stranger", "agent_client"),
		"a person":      at.tok("acme", "olga", "operator"),
		"an admin":      at.tok("acme", "ann", "tenant_admin"),
		"extra role":    at.tok("acme", "svc-refunds", "agent_client", "developer"),
		"in-process id": at.tok("acme", "agent:refunds", "agent_client"),
	} {
		if c, _ := rpcCode(at.mcp(auth, "read_metrics", "read_metrics", `{"service":"checkout"}`, nil)); c != -32012 {
			t.Errorf("%s called a tool: %d", name, c)
		}
		if c, _ := rpcCode(list(auth)); c != -32012 {
			t.Errorf("%s listed tools: %d", name, c)
		}
		if r := at.send("POST", "/v1/runs", auth, "application/json", `{"agent":"refunds"}`, nil); r.status != 403 {
			t.Errorf("%s registered a run: %d", name, r.status)
		}
	}
	// The orchestrator's role speaks for people; a token with it is no token.
	forged := map[string]string{"dev.surya/onBehalfOf": "ann", "dev.surya/runId": "11111111-2222-4333-8444-555555555555"}
	if r := at.mcp(at.tok("acme", "agent:x", "agent_runtime"), "read_metrics", "read_metrics", `{"service":"checkout"}`, forged); r.status != 401 {
		t.Errorf("token with the orchestrator role: %d", r.status)
	}
	if n := at.upstreamCalls("read_metrics") - before; n != 0 {
		t.Fatalf("refused callers reached the tool %d times", n)
	}
	bot := at.tok("acme", "svc-refunds", "agent_client")
	if r := at.send("POST", "/v1/runs", bot, "application/json", `{"agent":"payroll"}`, nil); r.status != 403 {
		t.Errorf("run under another agent's name: %d", r.status)
	}
	for _, body := range []string{`{}`, `{"version":"v2"}`} {
		if r := at.send("POST", "/v1/runs", bot, "application/json", body, nil); r.status != 403 {
			t.Errorf("run of an unreviewed version %s: %d", body, r.status)
		}
	}
	r := at.send("POST", "/v1/runs", bot, "application/json", `{"version":"v1","launch":"service"}`, nil)
	if r.status != 201 || !strings.Contains(r.body, `"agent":"refunds"`) {
		t.Fatalf("own run: %d %s", r.status, r.body)
	}
	meta := map[string]string{"dev.surya/runId": field(r, "run_id")}
	if c, _ := rpcCode(at.mcp(bot, "read_metrics", "read_metrics", `{"service":"checkout"}`, nil)); c != -32012 {
		t.Errorf("call without a run: %d", c)
	}
	if c, _ := rpcCode(at.mcp(bot, "restart_service", "restart_service", `{"service":"checkout"}`, meta)); c != -32012 {
		t.Errorf("tool outside the record: %d", c)
	}
	if l := list(bot); strings.Contains(l.body, "restart_service") || !strings.Contains(l.body, "read_metrics") {
		t.Errorf("listed tools are not the record's: %s", l.body)
	}
	if c, _ := rpcCode(at.mcp(bot, "read_metrics", "read_metrics", `{"service":"checkout"}`, meta)); c != 0 {
		t.Errorf("registered agent refused: %d", c)
	}
}

// The login API: only a tenant admin binds, prod needs MFA and a second person, and no other
// tenant sees or touches a login.
func TestLoginBindingAbuse(t *testing.T) {
	rt := startRelease(t)
	seed := make([]byte, ed25519.SeedSize) // startRelease's release key
	seed[0] = 7
	const keyID = "release:2026-12"
	priv := ed25519.NewKeyFromSeed(seed)
	reg := &agents.Registry{DB: rt.db.App, Keys: signing.Keyring{keyID: signing.Ed25519Public(priv.Public().(ed25519.PublicKey))}}
	for env, kind := range rt.kinds {
		ctx := regtest.Ctx(rt.tenants["acme"][0], rt.envs["acme/"+env], kind, "seed", "tenant_admin")
		if err := tenancy.WithTx(ctx, rt.db.App, func(tx pgx.Tx) error {
			return reg.RegisterTx(ctx, tx, []byte(regtest.ExternalAgent("refunds")), agents.Source{
				Pack: "p", CommitSHA: strings.Repeat("c", 40), BundleDigest: "sha256:" + strings.Repeat("b", 64),
			}, keyID, signing.Ed25519Private(priv))
		}); err != nil {
			t.Fatal(err)
		}
	}
	const path = "/v1/agents/refunds/logins"
	const svc = `{"subject":"svc-refunds"}`
	admin := func(env, sub string) func(string, string, string) reply {
		return rt.as("acme", env, sub, "mfa", "tenant_admin")
	}
	for name, r := range map[string]reply{
		"no token":        rt.send("POST", path, "", "application/json", svc, nil),
		"release manager": rt.as("acme", "dev", "rm", "mfa", "release_manager")("POST", path, svc),
		"the agent":       rt.as("acme", "dev", "svc-refunds", "", "agent_client")("POST", path, svc),
		"prod, no MFA":    rt.as("acme", "prod", "ann", "pwd", "tenant_admin")("POST", path, svc),
		"other tenant":    rt.as("globex", "dev", "eve", "mfa", "tenant_admin")("POST", path, svc),
		"injection":       admin("dev", "ann")("POST", "/v1/agents/x'%20OR%201=1--/logins", svc),
		"oversized":       admin("dev", "ann")("POST", path, `{"subject":"`+strings.Repeat("a", 5000)+`"}`),
		"extra field":     admin("dev", "ann")("POST", path, `{"subject":"s","status":"active"}`),
	} {
		if r.status < 400 || r.status >= 500 {
			t.Errorf("%s bound a login: %d %s", name, r.status, r.body)
		}
	}
	r := admin("prod", "ann")("POST", path, svc)
	if r.status != 201 || field(r, "status") != "pending" {
		t.Fatalf("bind in prod: %d %s", r.status, r.body)
	}
	one := path + "/" + field(r, "id")
	for name, r := range map[string]reply{
		"requester confirms":    rt.as("acme", "prod", "ann", "mfa", "tenant_admin", "security_reviewer")("POST", one+"/confirm", ""),
		"second admin confirms": admin("prod", "bob")("POST", one+"/confirm", ""),
		"operator confirms":     rt.as("acme", "prod", "u-1", "mfa", "security_reviewer")("POST", one+"/confirm", ""),
		"other tenant confirms": rt.as("globex", "dev", "eve", "mfa", "tenant_admin")("POST", one+"/confirm", ""),
		"other env confirms":    admin("dev", "bob")("POST", one+"/confirm", ""),
		"viewer removes":        rt.as("acme", "prod", "vic", "mfa", "viewer")("DELETE", one, ""),
		"other tenant removes":  rt.as("globex", "dev", "eve", "mfa", "tenant_admin")("DELETE", one, ""),
	} {
		if r.status != 403 && r.status != 404 {
			t.Errorf("%s: %d %s", name, r.status, r.body)
		}
	}
	if r := rt.as("globex", "dev", "eve", "mfa", "tenant_admin")("GET", path, ""); strings.Contains(r.body, "svc-refunds") {
		t.Errorf("another tenant read the login: %s", r.body)
	}
	if r := rt.as("acme", "prod", "sec", "mfa", "security_reviewer")("POST", one+"/confirm", ""); r.status != 200 || field(r, "status") != "active" {
		t.Fatalf("security reviewer: %d %s", r.status, r.body)
	}
	// Opening a closed environment takes two admins; prod never opens.
	for name, c := range map[string]struct {
		r    reply
		want int
	}{
		"prod":           {admin("dev", "ann")("POST", "/v1/environments/prod/open", ""), 403},
		"one admin":      {admin("dev", "ann")("PUT", "/v1/environments/qa", `{"apiVersion":"surya.dev/v1","kind":"Environment","name":"qa","environment_kind":"testing","agent_registration":"report"}`), 400},
		"developer":      {rt.as("acme", "dev", "d", "mfa", "developer")("POST", "/v1/environments/qa/open", ""), 403},
		"other tenant":   {rt.as("globex", "dev", "eve", "mfa", "tenant_admin")("POST", "/v1/environments/qa/open", ""), 404},
		"no token":       {rt.send("POST", "/v1/environments/qa/open", "", "", "", nil), 401},
		"no strong auth": {rt.as("acme", "dev", "ann", "pwd", "tenant_admin")("POST", "/v1/environments/qa/open", ""), 403},
	} {
		if c.r.status != c.want {
			t.Errorf("open %s: %d %s", name, c.r.status, c.r.body)
		}
	}
	for i, want := range []int{202, 403} {
		if r := admin("dev", "ann")("POST", "/v1/environments/qa/open", ""); r.status != want {
			t.Errorf("open, call %d by one admin: %d %s", i+1, r.status, r.body)
		}
	}
}
