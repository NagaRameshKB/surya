//go:build chaos

package chaos

import (
	"context"
	"errors"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	"github.com/NagaRameshKB/surya/internal/killswitch"
	"github.com/NagaRameshKB/surya/internal/killswitch/kstest"
	"github.com/NagaRameshKB/surya/internal/killswitch/plane"
	"github.com/NagaRameshKB/surya/internal/tenancy"
)

// TestGovernorLoopHaltsRun closes the governor suite gap (issue #45): an agent run that
// repeats the same tool call past governor.loop_repeats on a running agentgw is suspended by
// the governor, halted through NATS (another process's halt state sees it within the
// kill-switch budget), audited as a governor halt, and its later calls are refused while other
// runs keep working.
func TestGovernorLoopHaltsRun(t *testing.T) {
	tg := start(t)
	other, err := plane.Start(tg.rig.Cfg, nil) // a second process on the same halt plane (surya-gw)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(other.Close)
	// A new process starts halted until it sees a verified RESUMED value and a heartbeat; wait
	// for that so the checks below see the run halt and not the start-up state.
	kstest.WaitRunning(t, other.State)
	// The orchestrator's identity exists only in process, so the run calls as its worker does.
	agent := tenancy.WithPrincipal(context.Background(), tenancy.Principal{
		Issuer: "surya://orchestrator", Subject: "agent:ops-bot", TenantID: tg.tid, EnvironmentID: tg.env,
		EnvKind: "dev", Roles: []string{tenancy.RoleAgentRuntime},
	})
	const run, calm = "7f3c2a10-0000-4000-8000-0000000000a1", "7f3c2a10-0000-4000-8000-0000000000a2"
	call := func(runID string) reply {
		body := `{"jsonrpc":"2.0","id":1,"method":"tools/call","params":{"name":"read_metrics","arguments":{"service":"checkout"},` +
			`"_meta":{"io.modelcontextprotocol/protocolVersion":"2026-07-28","io.modelcontextprotocol/clientCapabilities":{},` +
			`"dev.surya/onBehalfOf":"alice","dev.surya/runId":"` + runID + `"}}}`
		req := httptest.NewRequestWithContext(agent, "POST", "/mcp/demo-ops", strings.NewReader(body))
		req.SetPathValue("server", "demo-ops")
		for k, v := range map[string]string{"MCP-Protocol-Version": "2026-07-28", "Mcp-Method": "tools/call", "Mcp-Name": "read_metrics"} {
			req.Header.Set(k, v)
		}
		rec := httptest.NewRecorder()
		tg.built.MCP.ServeHTTP(rec, req)
		return reply{status: rec.Code, body: rec.Body.String()}
	}
	if r := call(run); !ok(r) {
		t.Fatalf("baseline call: %d %s", r.status, r.body)
	}
	key := killswitch.RunKey(tg.tid, tg.env, run)
	var looped time.Time
	for i := range 10 { // the example config allows 3 identical calls per run
		r := call(run)
		if !ok(r) {
			if !strings.Contains(r.body, "-32015") && !strings.Contains(r.body, "-32014") {
				t.Fatalf("call %d refused for another reason: %s", i+2, r.body)
			}
			looped = time.Now()
			break
		}
	}
	if looped.IsZero() {
		t.Fatal("the governor never stopped a run repeating the same tool call")
	}
	waitFor(t, "the halt to reach another process", func() bool { return errors.Is(other.State.Check(key), killswitch.ErrRunHalted) })
	if d := time.Since(looped); d > 2*time.Second {
		t.Errorf("halt reached another process after %v", d)
	}
	upstream := tg.up.calls.Load()
	for range 5 {
		if r := call(run); ok(r) || !strings.Contains(r.body, "-32014") {
			t.Fatalf("halted run still served or not reported as halted: %s", r.body)
		}
	}
	if n := tg.up.calls.Load() - upstream; n != 0 {
		t.Fatalf("halted run reached the tool %d times", n)
	}
	if r := call(calm); !ok(r) {
		t.Fatalf("another run was refused by one run's loop: %s", r.body)
	}
	if err := other.State.Check(""); errors.Is(err, killswitch.ErrGlobalHalt) {
		t.Fatal("a run loop halted the whole platform")
	}
	var global int
	if err := tg.db.Admin.QueryRow(context.Background(), `SELECT count(*) FROM surya.audit_records
		WHERE event_type = 'killswitch.halt' AND payload::jsonb->>'scope' = 'global'`).Scan(&global); err != nil {
		t.Fatal(err)
	}
	if global != 0 {
		t.Fatalf("a run loop issued %d global halts", global)
	}
	var n int
	if err := tg.db.Admin.QueryRow(context.Background(), `SELECT count(*) FROM surya.audit_records
		WHERE event_type = 'killswitch.halt' AND payload::jsonb->>'run_id' = $1 AND payload::jsonb->>'issued_by' LIKE 'governor:%'`, run).Scan(&n); err != nil {
		t.Fatal(err)
	}
	if n != 1 {
		t.Fatalf("%d governor halt audit records for the run, want 1", n)
	}
}
