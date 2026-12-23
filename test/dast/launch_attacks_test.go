//go:build dast

package dast

import (
	"strings"
	"testing"
)

// Who may approve an agent's write (docs/design/agent-registration.md, section 9): not the person
// who launched it, not its operators, and nobody can hide a launcher or name another one.
func TestAgentTeamCannotApproveItsWrites(t *testing.T) {
	at := startAgent(t)
	at.bind("refunds", "svc-refunds", "demo-ops/restart_service") // its record lists the operator u-1
	at.db.RequireRegistration(t, at.tenants["acme"][1])
	bot := at.tok("acme", "svc-refunds", "agent_client")
	register := func(launch, launcher string) reply {
		hdr := map[string]string{}
		if launcher != "" {
			hdr["X-Surya-Launched-By"] = strings.TrimPrefix(launcher, "Bearer ")
		}
		return at.send("POST", "/v1/runs", bot, "application/json", `{"version":"v1"`+launch+`}`, hdr)
	}
	const person, service = `,"launch":"person"`, `,"launch":"service"`
	lena := at.tok("acme", "lena", "developer", "hitl_reviewer")
	for name, r := range map[string]reply{
		"nobody named":        register("", ""),
		"person, no proof":    register(person, ""),
		"a name, not a token": register(person, "lena"),
		"unsigned token":      register(person, "eyJhbGciOiJub25lIn0.eyJzdWIiOiJib2IifQ."),
		"tampered token":      register(person, lena+"x"),
		"another tenant's":    register(person, at.tok("globex", "lena", "developer")),
		"its own token":       register(person, bot),
		"hidden launcher":     register(service, lena),
		"in the body":         register(service+`,"launched_by":"bob"`, ""),
	} {
		if r.status < 400 || r.status >= 500 || strings.Contains(r.body, "eyJ") {
			t.Errorf("%s: %d %s", name, r.status, r.body)
		}
	}
	for launch, launcher := range map[string]string{person: lena, service: ""} {
		r := register(launch, launcher)
		if r.status != 201 {
			t.Fatalf("%s: %d %s", launch, r.status, r.body)
		}
		_, data := rpcCode(at.mcp(bot, "restart_service", "restart_service", `{"service":"checkout"}`, map[string]string{"dev.surya/runId": field(r, "run_id")}))
		id, _ := data["approvalId"].(string)
		if id == "" {
			t.Fatalf("no approval: %v", data)
		}
		decide := func(auth string) int {
			return at.send("POST", "/v1/approvals/"+id+"/decision", auth, "application/json", `{"approve":true}`, nil).status
		}
		if s := decide(at.tok("acme", "u-1", "hitl_reviewer")); s != 403 {
			t.Errorf("%s: an operator of the agent approved: %d", launch, s)
		}
		if s := decide(at.tok("acme", "u-1", "tenant_admin")); s != 403 {
			t.Errorf("%s: an operator approved as tenant admin: %d", launch, s)
		}
		if s := decide(lena); launcher != "" && s != 403 {
			t.Errorf("the launcher approved: %d", s)
		}
		if n := at.upstreamCalls("restart_service"); n != 0 {
			t.Fatalf("the write reached the tool %d times", n)
		}
		if s := decide(at.tok("acme", "bob", "hitl_reviewer")); launcher != "" && s != 200 {
			t.Errorf("an independent reviewer: %d", s)
		}
	}
}
