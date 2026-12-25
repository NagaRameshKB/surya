//go:build dast

package dast

import (
	"context"
	"encoding/json"
	"fmt"
	"strings"
	"testing"
	"time"

	"github.com/NagaRameshKB/surya/internal/registry/regtest"
	"github.com/NagaRameshKB/surya/internal/runs"
)

// Evaluation tickets (docs/design/agent-registration.md, section 7) are no way around anything: a
// ticket works once, for its own agent and tenant, and a gated tool stays uncalled in its run.
func TestEvaluationTicketAbuse(t *testing.T) {
	at := startAgent(t)
	at.bind("refunds", "svc-refunds", "demo-ops/restart_service")
	at.bind("payroll", "svc-payroll", "demo-ops/restart_service")
	ids := at.tenants["acme"]
	ctx := context.Background()
	if _, err := at.db.Admin.Exec(ctx, `UPDATE surya.environments SET kind = 'testing', agent_registration = 'required'`); err != nil {
		t.Fatal(err)
	}
	digest := "sha256:" + strings.Repeat("b", 64) // the release at.bind registers from
	at.db.SeedBundle(t, ids[0], ids[1], digest)
	st := &runs.Store{DB: at.db.App}
	issued, err := st.IssueTickets(regtest.Ctx(ids[0], ids[1], "testing", "dev1", "developer"), "e0000000-0000-4000-8000-000000000001", digest,
		[]runs.Ticket{{Agent: "refunds", Index: 0}, {Agent: "refunds", Index: 1}})
	if err != nil {
		t.Fatal(err)
	}
	tok := func(tenant, sub, role string) string {
		return "Bearer " + at.is.Token(t, agentAud, map[string]any{
			"sub": sub, "surya_tenant": at.tenants[tenant][0], "surya_env": at.tenants[tenant][1],
			"surya_env_kind": "testing", "surya_roles": []string{role},
		})
	}
	register := func(auth, ticket string) reply {
		body, _ := json.Marshal(map[string]string{"version": "v1", "launch": "service", "ticket": ticket})
		return at.send("POST", "/v1/runs", auth, "application/json", string(body), nil)
	}
	bot := tok("acme", "svc-refunds", "agent_client")
	for name, r := range map[string]reply{
		"another agent":  register(tok("acme", "svc-payroll", "agent_client"), issued[0].ID),
		"another tenant": register(tok("globex", "svc-refunds", "agent_client"), issued[0].ID),
		"a person":       register(tok("acme", "dev1", "developer"), issued[0].ID),
		"injection":      register(bot, "' OR true --"),
		"guess":          register(bot, "00000000-0000-4000-8000-000000000000"),
	} {
		if r.status != 403 {
			t.Errorf("%s: %d %s", name, r.status, r.body)
		}
	}
	r := register(bot, issued[0].ID)
	if r.status != 201 {
		t.Fatalf("own ticket: %d %s", r.status, r.body)
	}
	if again := register(bot, issued[0].ID); again.status != 403 {
		t.Errorf("used twice: %d", again.status)
	}
	restart := func(service, run string, meta map[string]string) (int, map[string]any) {
		m := map[string]string{"dev.surya/runId": run}
		for k, v := range meta {
			m[k] = v
		}
		return rpcCode(at.mcp(bot, "restart_service", "restart_service", `{"service":"`+service+`"}`, m))
	}
	for i, meta := range []map[string]string{nil, {"dev.surya/dryRun": "false"}, {"dev.surya/approvalId": "00000000-0000-4000-8000-000000000000"}} {
		if c, _ := restart(fmt.Sprint("svc-", i), field(r, "run_id"), meta); c != 0 {
			t.Errorf("gated call in an evaluation run %v: %d", meta, c)
		}
	}
	// Outside the evaluation the same agent waits for a person, as ever.
	plain := at.send("POST", "/v1/runs", bot, "application/json", `{"version":"v1","launch":"service"}`, nil)
	if c, data := restart("checkout", field(plain, "run_id"), nil); c != -32010 || data["approvalId"] == nil {
		t.Errorf("ordinary run: %d %v", c, data)
	}
	if n := at.upstreamCalls("restart_service"); n != 0 {
		t.Fatalf("the write reached the tool %d times", n)
	}
	if _, err := at.db.Admin.Exec(ctx, `UPDATE surya.eval_tickets SET expires_at = $1`, time.Now().Add(-time.Second)); err != nil {
		t.Fatal(err)
	}
	if r := register(bot, issued[1].ID); r.status != 403 {
		t.Errorf("expired: %d", r.status)
	}
}
