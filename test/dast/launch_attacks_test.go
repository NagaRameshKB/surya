//go:build dast

package dast

import (
	"io/fs"
	"os"
	"path/filepath"
	"regexp"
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
	proof := func(tenant, sub string, more ...string) string {
		return at.launchTok(tenant, sub, append([]string{launchAud}, more...), "developer", "hitl_reviewer")
	}
	lenaProof := proof("acme", "lena")
	for name, r := range map[string]reply{
		"nobody named":         register("", ""),
		"person, no proof":     register(person, ""),
		"a name, not a token":  register(person, "lena"),
		"unsigned token":       register(person, "eyJhbGciOiJub25lIn0.eyJzdWIiOiJib2IifQ."),
		"tampered token":       register(person, lenaProof+"x"),
		"another tenant's":     register(person, proof("globex", "lena")),
		"its own token":        register(person, bot),
		"its own proof":        register(person, proof("acme", "svc-refunds")),
		"a login token":        register(person, lena),
		"a login for surya-gw": register(person, at.launchTok("acme", "lena", []string{aud}, "developer")),
		"proof and login":      register(person, proof("acme", "lena", agentAud)),
		"proof and gw login":   register(person, proof("acme", "lena", aud)),
		"hidden launcher":      register(service, lenaProof),
		"in the body":          register(service+`,"launched_by":"bob"`, ""),
	} {
		if r.status < 400 || r.status >= 500 || strings.Contains(r.body, "eyJ") {
			t.Errorf("%s: %d %s", name, r.status, r.body)
		}
	}
	for launch, launcher := range map[string]string{person: lenaProof, service: ""} {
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

// A compromised agent cannot approve its own write with what its launcher gave it: it hides the
// launcher in a second run and decides that run's approval as the launcher.
func TestLaunchTokenCannotApprove(t *testing.T) {
	at := startAgent(t)
	at.bind("refunds", "svc-refunds", "demo-ops/restart_service")
	at.db.RequireRegistration(t, at.tenants["acme"][1])
	bot := at.tok("acme", "svc-refunds", "agent_client")
	held := at.launchTok("acme", "lena", []string{launchAud}, "developer", "hitl_reviewer", "tenant_admin")
	register := func(body string, hdr map[string]string) reply {
		return at.send("POST", "/v1/runs", bot, "application/json", body, hdr)
	}
	if r := register(`{"version":"v1","launch":"person"}`, map[string]string{"X-Surya-Launched-By": held}); r.status != 201 {
		t.Fatalf("an honest launch: %d %s", r.status, r.body)
	}
	hidden := register(`{"version":"v1","launch":"service"}`, nil)
	_, data := rpcCode(at.mcp(bot, "restart_service", "restart_service", `{"service":"checkout"}`, map[string]string{"dev.surya/runId": field(hidden, "run_id")}))
	id, _ := data["approvalId"].(string)
	if id == "" {
		t.Fatalf("no approval: %v", data)
	}
	if r := at.send("POST", "/v1/approvals/"+id+"/decision", "Bearer "+held, "application/json", `{"approve":true}`, nil); r.status != 401 {
		t.Errorf("the agent approved as its launcher: %d %s", r.status, r.body)
	}
	if n := at.upstreamCalls("restart_service"); n != 0 {
		t.Errorf("the write reached the tool %d times", n)
	}
}

// A launch token is no login on any route, those added later included: the routes come from the source.
func TestLaunchTokenOpensNoRoute(t *testing.T) {
	at := startAgent(t)
	held := "Bearer " + at.launchTok("acme", "lena", []string{launchAud}, "tenant_admin", "operator", "hitl_reviewer", "security_reviewer")
	public := regexp.MustCompile(`^/(healthz|readyz|metrics|console/|\.well-known/|v1/github/(webhooks|bundles)/)`)
	route, param := regexp.MustCompile(`"(GET|POST|PUT|DELETE|PATCH) (/[^"]*)"`), regexp.MustCompile(`\{[^}]*\}`)
	refused := 0
	err := filepath.WalkDir("../../internal", func(p string, d fs.DirEntry, err error) error {
		if err != nil || d.IsDir() || !strings.HasSuffix(p, ".go") || strings.HasSuffix(p, "_test.go") || strings.Contains(p, "/llmgw/") {
			return err
		}
		src, err := os.ReadFile(p)
		for _, m := range route.FindAllStringSubmatch(string(src), -1) {
			if public.MatchString(m[2]) {
				continue
			}
			switch r := at.send(m[1], param.ReplaceAllString(m[2], "x"), held, "application/json", "{}", nil); r.status {
			case 401:
				refused++
			case 404: // not served in this configuration (release)
			default:
				t.Errorf("%s %s took a launch token: %d", m[1], m[2], r.status)
			}
		}
		return err
	})
	if err != nil || refused < 25 {
		t.Fatalf("%d routes refused the token (%v), want at least 25", refused, err)
	}
}
