package console_test

import (
	"context"
	"fmt"
	"strings"
	"testing"
	"time"

	"github.com/NagaRameshKB/surya/contracts"
	"github.com/NagaRameshKB/surya/internal/audit"
	"github.com/NagaRameshKB/surya/internal/registry/regtest"
)

// Before an environment is closed, its admin sees who would be refused and what they use.
func TestUnregisteredLogins(t *testing.T) {
	e := newEnv(t)
	dev := e.envs["dev"]
	call := func(tid, env, sub, typ string, payload map[string]any) {
		t.Helper()
		if err := (audit.Recorder{DB: e.db.App}).Record(e.as(tid, env, sub, "agent_client"), audit.Event{Type: typ, Payload: payload}); err != nil {
			t.Fatal(err)
		}
	}
	admin := e.as(e.tid, dev, "ann", "tenant_admin")
	for _, a := range []string{"refunds", "gone"} {
		regtest.RegisterAgent(t, admin, e.svc.Registry, e.key, "p", regtest.ExternalAgent(a))
		regtest.BindLogin(t, admin, e.svc.Registry, e.key, a, "https://idp", "svc-"+a)
		call(e.tid, dev, "svc-"+a, "tool.call", map[string]any{"tool": "pay/read"})
	}
	if _, err := e.db.Admin.Exec(context.Background(), `UPDATE surya.agent_registry SET status = 'retired' WHERE name = 'gone'`); err != nil {
		t.Fatal(err)
	}
	call(e.tid, dev, "team#bot", "llm.invoke", map[string]any{"agent": "Helper Bot"})
	call(e.tid, dev, "team#bot", "llm.invoke", map[string]any{"agent": "helper"})
	call(e.tid, dev, "team#bot", "llm.complete", map[string]any{"cost_micro_usd": 70})
	call(e.tid, dev, "team#bot", "tool.call", map[string]any{"tool": "demo-ops/read_metrics"})
	call(e.tid, dev, "team#bot", "tool.call", map[string]any{"tool": "demo-ops/read_metrics"})
	call(e.tid, dev, "ann", "agent.budget", map[string]any{"agent": "refunds"}) // not a call of an agent
	call(e.tid, e.envs["prod"], "prod-bot", "tool.call", map[string]any{"tool": "x/y"})
	call(e.oid, e.oth["dev"], "foreign", "tool.call", map[string]any{"tool": "x/y"})

	u, err := e.svc.Unregistered(admin)
	if err != nil || u.Registration != "report" || u.WindowDays != 30 || len(u.Logins) != 2 {
		t.Fatalf("%+v %v", u, err)
	}
	bot, gone := u.Logins[0], u.Logins[1]
	if bot.Issuer != "https://idp" || bot.Subject != "team#bot" || fmt.Sprint(bot.Agents, bot.Tools) != "[Helper Bot helper] [demo-ops/read_metrics]" ||
		bot.ModelCalls != 2 || bot.SpentMicro != 70 || time.Since(bot.LastUse) > time.Minute || gone.Subject != "svc-gone" {
		t.Fatalf("%+v", u.Logins)
	}
	// The draft carries what was seen, and does not pass until the team has completed it.
	if !strings.Contains(bot.Draft, "name: helper\n") || !strings.Contains(bot.Draft, "  - tool: demo-ops/read_metrics\n") {
		t.Fatalf("draft %s", bot.Draft)
	}
	if _, err := contracts.DecodeYAML([]byte(bot.Draft)); err != nil {
		t.Fatalf("the draft is not YAML: %v\n%s", err, bot.Draft)
	}
	if _, err := contracts.ValidateYAML(contracts.SchemaAgent, []byte(bot.Draft)); err == nil {
		t.Fatal("an empty draft passes as a reviewed record")
	}
	if c, out := do(t, e.as(e.tid, dev, "vic", "viewer"), e.svc, "GET", "/v1/registry/unregistered", ""); c != 200 || len(out["logins"].([]any)) != 2 {
		t.Fatalf("%d %v", c, out)
	}
	if c, _ := do(t, e.as(e.tid, dev, "svc", "agent_client"), e.svc, "GET", "/v1/registry/unregistered", ""); c != 403 {
		t.Fatalf("an agent read the list: %d", c)
	}
	e.svc.Now = func() time.Time { return time.Now().Add(31 * 24 * time.Hour) }
	if u, err := e.svc.Unregistered(admin); err != nil || len(u.Logins) != 0 {
		t.Fatalf("older than the window: %+v %v", u, err)
	}
}
