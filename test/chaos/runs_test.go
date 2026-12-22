//go:build chaos

package chaos

import (
	"context"
	"encoding/json"
	"strings"
	"testing"
)

// Client runs (docs/design/client-adapters.md, G1) with PostgreSQL down: registration and
// unconfirmed run ids are refused, and a halt of a client run still lands and holds.
func TestPostgresOutageClientRuns(t *testing.T) {
	tg := start(t)
	bot := tg.tok("agent:w", "agent_client")
	r := tg.send("POST", "/v1/runs", bot, `{"agent":"w"}`, nil)
	var run struct {
		ID string `json:"run_id"`
	}
	if err := json.Unmarshal([]byte(r.body), &run); r.status != 201 || err != nil {
		t.Fatalf("register: %d %s", r.status, r.body)
	}
	call := func(id string) reply {
		body := `{"jsonrpc":"2.0","id":1,"method":"tools/call","params":{"name":"read_metrics","arguments":{"service":"checkout"},` +
			`"_meta":{"io.modelcontextprotocol/protocolVersion":"2026-07-28","io.modelcontextprotocol/clientCapabilities":{},"dev.surya/runId":"` + id + `"}}}`
		return tg.send("POST", "/mcp/demo-ops", bot, body, map[string]string{
			"MCP-Protocol-Version": "2026-07-28", "Mcp-Method": "tools/call", "Mcp-Name": "read_metrics",
		})
	}
	if r := call(run.ID); !ok(r) {
		t.Fatalf("baseline %d %s", r.status, r.body)
	}
	tg.pg.cut()
	if r := tg.send("POST", "/v1/runs", bot, `{"agent":"w"}`, nil); r.status != 503 {
		t.Fatalf("registration with the database down: %d %s", r.status, r.body)
	}
	if r := call("11111111-2222-4333-8444-555555555555"); ok(r) {
		t.Fatalf("unconfirmed run admitted with the database down: %s", r.body)
	}
	// The kill switch does not need PostgreSQL: the halt of the client run lands now.
	op := tg.tok("olga", "operator")
	if r := tg.send("POST", "/v1/halts/runs/"+run.ID, op, `{"reason":"chaos"}`, nil); r.status != 202 {
		t.Fatalf("halt with the database down: %d %s", r.status, r.body)
	}
	tg.pg.restore()
	waitFor(t, "the halt to stop the client run", func() bool {
		return strings.Contains(call(run.ID).body, "-32014")
	})
}

// Starting an agent run over A2A with PostgreSQL down is refused as an outage (503, retry),
// not as a denial (403), leaves no task behind, and works again when the database returns.
// The database goes down before the first request: a warm environment cache (envmgr.ProfileTTL)
// would let the policy check pass and hide the lookup failure.
func TestPostgresOutageAgentRunStart(t *testing.T) {
	tg := start(t)
	peer := tg.tok("peer-a", "developer")
	send := func(tok string) reply {
		return tg.send("POST", "/message:send", tok, `{"message":{"messageId":"m","role":"ROLE_USER","parts":[{"text":"status?"}]}}`,
			map[string]string{"A2A-Version": "1.0"})
	}
	tg.pg.cut()
	if r := send(peer); r.status != 503 || !strings.Contains(r.body, "UNAVAILABLE") {
		t.Fatalf("run start with the database down: %d %s", r.status, r.body)
	}
	tg.pg.restore()
	var tasks int
	if err := tg.db.Admin.QueryRow(context.Background(), `SELECT count(*) FROM surya.a2a_tasks`).Scan(&tasks); err != nil || tasks != 0 {
		t.Fatalf("a refused start left %d tasks (%v)", tasks, err)
	}
	waitFor(t, "run starts to recover", func() bool { return send(peer).status == 200 })
	if r := send(tg.tok("vic", "viewer")); r.status != 403 {
		t.Fatalf("a denial must stay a denial: %d %s", r.status, r.body)
	}
}
