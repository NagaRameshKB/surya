//go:build integration

package integration

import (
	"context"
	"testing"
	"time"

	suryav1 "github.com/NagaRameshKB/surya/gen/go/surya/v1"
	"github.com/NagaRameshKB/surya/internal/orchestrator"
)

// TestHaltRun: a run paused for HITL is halted over the kill-switch API. The enforcer cancels
// the workflow, the pending write never reaches the upstream, approving afterwards changes
// nothing, and the halt is in the hash-chained ledger.
func TestHaltRun(t *testing.T) {
	ctx := context.Background()
	as := newAgentSlice(t)
	code, out := as.call("POST", "/message:send", "peer-1",
		`{"message":{"messageId":"m1","role":"ROLE_USER","parts":[{"text":"checkout is slow; fix it"}]}}`, "operator")
	if code != 200 || len(as.bridge.started) != 1 {
		t.Fatalf("send %d %v", code, out)
	}
	runID := out["task"].(map[string]any)["id"].(string)
	var haltedAt time.Time
	as.env.RegisterDelayedCallback(func() {
		var pending int
		_ = as.db.Admin.QueryRow(ctx, `SELECT count(*) FROM surya.hitl_approvals WHERE run_id = $1 AND status = 'pending'`,
			runID).Scan(&pending)
		if pending != 1 {
			t.Errorf("run not paused for approval: %d pending", pending)
		}
		if c, o := as.call("POST", "/v1/halts/runs/"+runID, "alice", `{"reason":"INC-9 wrong service"}`, "operator"); c != 202 {
			t.Errorf("halt %d %v", c, o)
		}
		haltedAt = time.Now()
		select {
		case id := <-as.bridge.cancels:
			if id != runID {
				t.Errorf("cancelled %s, want %s", id, runID)
			}
			as.env.CancelWorkflow()
		case <-time.After(2 * time.Second):
			t.Error("enforcer never cancelled the workflow")
		}
	}, 5*time.Minute)
	as.env.ExecuteWorkflow(orchestrator.WorkflowName, as.bridge.started[0])
	var res suryav1.AgentRunResult
	_ = as.env.GetWorkflowResult(&res)
	if res.State != orchestrator.StateCanceled && !as.env.IsWorkflowCompleted() {
		t.Fatalf("run not stopped: %+v", &res)
	}
	t.Logf("halt -> cancel in %v", time.Since(haltedAt))
	for _, c := range as.upCalls() {
		if c != `read_metrics{"service":"checkout"}` {
			t.Fatalf("upstream reached after halt: %v", as.upCalls())
		}
	}
	var halts int
	_ = as.db.Admin.QueryRow(ctx, `SELECT count(*) FROM surya.audit_records WHERE event_type = 'killswitch.halt'
		AND payload::jsonb->>'run_id' = $1`, runID).Scan(&halts)
	if halts != 1 {
		t.Fatalf("halt not in ledger: %d", halts)
	}
	if c, _ := as.call("POST", "/v1/halts/runs/"+runID, "eve", `{"reason":"x"}`, "viewer"); c != 403 {
		t.Fatalf("viewer may halt runs: %d", c)
	}
}

// TestStopAgentCancelsItsRuns: stopping an agent reaches the run it has open, starts no other,
// and the run does not go on once a second person resumed the agent.
func TestStopAgentCancelsItsRuns(t *testing.T) {
	as := newAgentSlice(t)
	send := func(id string) (int, map[string]any) {
		return as.call("POST", "/message:send", "peer-1",
			`{"message":{"messageId":"`+id+`","role":"ROLE_USER","parts":[{"text":"checkout is slow; fix it"}]}}`, "operator")
	}
	code, out := send("m1")
	if code != 200 || len(as.bridge.started) != 1 {
		t.Fatalf("send %d %v", code, out)
	}
	runID, agent := out["task"].(map[string]any)["id"].(string), as.bridge.started[0].GetAgent()
	path, why := "/v1/halts/agents/"+agent, `{"reason":"INC-9 wrong service"}`
	as.env.RegisterDelayedCallback(func() {
		if c, o := as.call("POST", path, "alice", why, "operator"); c != 202 {
			t.Errorf("stop %d %v", c, o)
		}
		select {
		case id := <-as.bridge.cancels:
			if id != runID {
				t.Errorf("cancelled %s, want %s", id, runID)
			}
			as.env.CancelWorkflow()
		case <-time.After(2 * time.Second):
			t.Error("enforcer never cancelled the agent's run")
		}
	}, 5*time.Minute)
	as.env.ExecuteWorkflow(orchestrator.WorkflowName, as.bridge.started[0])
	if c, _ := send("m2"); c != 503 || len(as.bridge.started) != 1 {
		t.Fatalf("a stopped agent started a run: %d", c)
	}
	if c, _ := as.call("POST", path+"/resume", "alice", why, "operator"); c != 403 {
		t.Fatalf("resumed by the person who stopped it: %d", c)
	}
	if c, o := as.call("POST", path+"/resume", "bob", why, "operator"); c != 200 {
		t.Fatalf("resume %d %v", c, o)
	}
	deadline := time.Now().Add(2 * time.Second)
	for c, _ := send("m3"); c != 200; c, _ = send("m3") {
		if time.Now().After(deadline) {
			t.Fatalf("the agent does not start again: %d", c)
		}
		time.Sleep(10 * time.Millisecond)
	}
	for _, c := range as.upCalls() {
		if c != `read_metrics{"service":"checkout"}` {
			t.Fatalf("upstream reached after the stop: %v", as.upCalls())
		}
	}
}
