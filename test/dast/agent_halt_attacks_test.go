//go:build dast

package dast

import (
	"context"
	"strings"
	"testing"

	"github.com/nats-io/nats.go/jetstream"

	"github.com/NagaRameshKB/surya/internal/killswitch"
	"github.com/NagaRameshKB/surya/internal/testnats"
)

// The off switch of one agent (docs/design/agent-registration.md, section 10): a stopped agent
// reaches no tool and starts no run, and neither it, nor the person who stopped it, nor another
// tenant, nor a writer on NATS can start it again.
func TestAgentHaltAbuse(t *testing.T) {
	at := startAgent(t)
	at.bind("refunds", "svc-refunds")
	const path, why = "/v1/halts/agents/refunds", `{"reason":"INC-8 wrong refunds"}`
	post := func(path, auth, body string) reply { return at.send("POST", path, auth, "application/json", body, nil) }
	ids := at.tenants["acme"]
	bot, ann := at.tok("acme", "svc-refunds", "agent_client"), at.tok("acme", "ann", "operator")
	tool := func() int {
		c, _ := rpcCode(at.mcp(bot, "read_metrics", "read_metrics", `{"service":"x"}`, nil))
		return c
	}
	if c := tool(); c != 0 {
		t.Fatalf("baseline: %d", c)
	}
	for name, r := range map[string]reply{
		"no token":      post(path, "", why),
		"the agent":     post(path, bot, why),
		"developer":     post(path, at.tok("acme", "dev", "developer"), why),
		"no reason":     post(path, ann, `{}`),
		"extra field":   post(path, ann, `{"reason":"x","environment_id":"y"}`),
		"key injection": post("/v1/halts/agents/x.>", ann, why),
		"long name":     post("/v1/halts/agents/"+strings.Repeat("a", 64), ann, why),
		"foreign list":  at.send("GET", "/v1/halts/agents", bot, "", "", nil),
	} {
		if r.status < 400 || r.status >= 500 {
			t.Errorf("%s: %d %s", name, r.status, r.body)
		}
	}
	key := killswitch.AgentKey(ids[0], ids[1], "refunds")
	stopped := func() bool { return at.rig.Plane.State.Check(key) != nil }
	if r := post(path, at.tok("globex", "gus", "operator"), why); r.status != 202 { // stops only globex's agent of that name
		t.Fatalf("globex: %d %s", r.status, r.body)
	}
	if c := tool(); c != 0 || stopped() {
		t.Fatalf("another tenant stopped the agent: %d", c)
	}
	if r := post(path, ann, why); r.status != 202 {
		t.Fatalf("stop: %d %s", r.status, r.body)
	}
	waitFor(t, "the stop", stopped)
	before := at.upstreamCalls("read_metrics")
	r := at.mcp(bot, "read_metrics", "read_metrics", `{"service":"x"}`, nil)
	if c, _ := rpcCode(r); c != -32014 || !strings.Contains(r.body, `"scope":"agent"`) {
		t.Errorf("tool call of a stopped agent: %d %s", r.status, r.body)
	}
	if r := post("/v1/runs", bot, `{}`); r.status != 503 || !strings.Contains(r.body, `"scope":"agent"`) {
		t.Errorf("a stopped agent registered a run: %d %s", r.status, r.body)
	}
	for name, auth := range map[string]string{
		"the agent": bot, "who stopped it": ann, "globex": at.tok("globex", "eve", "operator"),
		"platform operator": at.opTok("pat", true, "platform_operator"),
	} {
		if r := post(path+"/resume", auth, why); name != "globex" && r.status != 403 {
			t.Errorf("resumed by %s: %d %s", name, r.status, r.body)
		}
	}
	js, err := jetstream.New(testnats.Conn(t, at.rig.Srv))
	if err != nil {
		t.Fatal(err)
	}
	kv, err := js.KeyValue(context.Background(), killswitch.BucketAgents)
	if err != nil {
		t.Fatal(err)
	}
	if err := kv.Purge(context.Background(), key); err != nil {
		t.Fatal(err)
	}
	if c := tool(); c != -32014 || !stopped() || at.upstreamCalls("read_metrics") != before {
		t.Fatalf("the agent works again: %d", c)
	}
	if r := post(path, ann, why); r.status != 202 { // the purge took the author with it: stop it again
		t.Fatalf("stop again: %d %s", r.status, r.body)
	}
	if r := post(path+"/resume", at.tok("acme", "bob", "operator"), why); r.status != 200 {
		t.Fatalf("resume by a second person: %d %s", r.status, r.body)
	}
	waitFor(t, "the resume", func() bool { return !stopped() })
	if c := tool(); c != 0 {
		t.Fatalf("after the resume: %d", c)
	}
}
