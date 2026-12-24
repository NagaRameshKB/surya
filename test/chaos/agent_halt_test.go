//go:build chaos

package chaos

import (
	"strings"
	"testing"
)

// The off switch of an agent does not need PostgreSQL. Resuming does, because the old runs must
// be closed and the ledger written first: with the database down the agent stays stopped.
func TestPostgresOutageAgentStop(t *testing.T) {
	tg := start(t)
	bot, ann, bob := tg.tok("agent:w", "agent_client"), tg.tok("ann", "operator"), tg.tok("bob", "operator")
	register := func() reply { return tg.send("POST", "/v1/runs", bot, `{"agent":"w"}`, nil) }
	post := func(path, tok string) int { return tg.send("POST", path, tok, `{"reason":"chaos"}`, nil).status }
	if r := register(); r.status != 201 {
		t.Fatalf("baseline: %d %s", r.status, r.body)
	}
	const path = "/v1/halts/agents/w"
	tg.pg.cut()
	if c := post(path, ann); c != 202 {
		t.Fatalf("stop with the database down: %d", c)
	}
	if c := post(path+"/resume", bob); c != 503 {
		t.Fatalf("resume with the database down: %d", c)
	}
	tg.pg.restore()
	waitFor(t, "the refusal of the stopped agent", func() bool { return strings.Contains(register().body, "halted") })
	waitFor(t, "the resume", func() bool { return post(path+"/resume", bob) == 200 })
	waitFor(t, "the agent to work again", func() bool { return register().status == 201 })
	if r := tg.send("GET", "/v1/halts/agents", ann, "", nil); r.status != 200 || strings.Contains(r.body, `"w"`) {
		t.Fatalf("still listed: %d %s", r.status, r.body)
	}
}
