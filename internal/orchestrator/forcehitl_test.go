package orchestrator

import "testing"

// A binding with force_hitl in the pack must reach the MCP gateway as a forced HITL pause
// on every call to that tool, and only that tool (GHSA-fg46-3qcg-9x8h).
func TestForceHITLBindingReachesGateway(t *testing.T) {
	plan := `{"steps":[{"tool":"demo-ops/read_metrics","arguments":{"service":"a"}},` +
		`{"tool":"demo-ops/restart_service","arguments":{"service":"a"}}]}`
	h := newHarness(t, plan)
	h.env.RegisterDelayedCallback(func() { h.env.SignalWorkflow(SignalHITL, HITLDecision{ApprovalID: "ap-1", Approved: true}) }, 1)
	in := input()
	in.ForceHitlTools = []string{"demo-ops/restart_service"}
	if res := h.run(t, in); res.State != StateCompleted {
		t.Fatalf("%+v", res)
	}
	// read, restart (paused for a human), restart again with the approval id.
	m := h.tools.metas
	if len(m) != 3 || m[2]["dev.surya/approvalId"] != "ap-1" {
		t.Fatalf("calls: %v", m)
	}
	if m[0]["dev.surya/forceHitl"] != "" || m[1]["dev.surya/forceHitl"] != "true" || m[2]["dev.surya/forceHitl"] != "true" {
		t.Fatalf("force_hitl binding not enforced: %v", m)
	}
}
