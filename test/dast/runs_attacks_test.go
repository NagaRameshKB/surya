//go:build dast

package dast

import (
	"encoding/json"
	"strings"
	"testing"
)

// Client runs and the requester's approval status (docs/design/client-adapters.md, G1-G3):
// a run id is admitted only for its owner, and the status endpoint leaks nothing.
func TestClientRunAbuse(t *testing.T) {
	at := startAgent(t)
	bot := at.tok("globex", "agent:w", "agent_client")
	r := at.send("POST", "/v1/runs", bot, "application/json", `{"agent":"w"}`, nil)
	var run struct {
		ID string `json:"run_id"`
	}
	if err := json.Unmarshal([]byte(r.body), &run); r.status != 201 || err != nil || len(run.ID) != 36 {
		t.Fatalf("register: %d %s", r.status, r.body)
	}
	for name, c := range map[string]struct{ auth, body string }{
		"no token":     {"", `{"agent":"w"}`},
		"viewer":       {at.tok("globex", "v", "viewer"), `{"agent":"w"}`},
		"orchestrator": {at.tok("globex", "agent:o", "agent_runtime"), `{"agent":"w"}`},
		"agent name":   {bot, `{"agent":"../../etc"}`},
		"extra field":  {bot, `{"agent":"w","kind":"workflow"}`},
		"oversized":    {bot, `{"agent":"` + strings.Repeat("a", 5000) + `"}`},
	} {
		if r := at.send("POST", "/v1/runs", c.auth, "application/json", c.body, nil); r.status < 400 || r.status >= 500 {
			t.Errorf("%s registered a run: %d", name, r.status)
		}
	}
	meta := map[string]string{"dev.surya/runId": run.ID}
	for name, auth := range map[string]string{
		"other agent":  at.tok("globex", "agent:x", "agent_client"),
		"other tenant": at.tok("acme", "agent:w", "agent_client"),
	} {
		if c, _ := rpcCode(at.mcp(auth, "read_metrics", "read_metrics", `{"service":"checkout"}`, meta)); c != -32012 {
			t.Errorf("%s used the run: %d", name, c)
		}
		if r := at.send("POST", "/v1/runs/"+run.ID+"/finish", auth, "application/json", `{"outcome":"completed"}`, nil); r.status != 404 {
			t.Errorf("%s finished the run: %d", name, r.status)
		}
	}
	forged := map[string]string{"dev.surya/runId": "11111111-2222-4333-8444-555555555555"}
	if c, _ := rpcCode(at.mcp(bot, "read_metrics", "read_metrics", `{"service":"checkout"}`, forged)); c != -32012 {
		t.Errorf("unregistered run id accepted: %d", c)
	}
	// The run's own gated call: the status endpoint answers its requester only, with no detail.
	_, data := rpcCode(at.mcp(bot, "restart_service", "restart_service", `{"service":"checkout","note":"s3cr3t"}`, meta))
	id, _ := data["approvalId"].(string)
	if id == "" {
		t.Fatalf("no approval: %v", data)
	}
	path := "/v1/runs/" + run.ID + "/approvals/" + id
	r = at.send("GET", path, bot, "", "", nil)
	if r.status != 200 || !strings.Contains(r.body, `"status":"pending"`) || strings.Contains(r.body, "s3cr3t") || strings.Contains(r.body, "restart") {
		t.Fatalf("requester status: %d %s", r.status, r.body)
	}
	for name, auth := range map[string]string{
		"reviewer":     at.tok("globex", "bob", "hitl_reviewer"),
		"other agent":  at.tok("globex", "agent:x", "agent_client"),
		"other tenant": at.tok("acme", "agent:w", "agent_client"),
		"no token":     "",
	} {
		if r := at.send("GET", path, auth, "", "", nil); r.status != 404 && r.status != 401 {
			t.Errorf("%s read the status: %d %s", name, r.status, r.body)
		}
	}
	if r := at.send("GET", "/v1/runs/"+run.ID+"/approvals/"+id+"?wait=3600", bot, "", "", nil); r.status != 400 {
		t.Errorf("unbounded long-poll: %d", r.status)
	}
	if r := at.send("POST", "/v1/runs/"+run.ID+"/finish", bot, "application/json", `{"outcome":"completed"}`, nil); r.status != 200 {
		t.Fatalf("finish: %d", r.status)
	}
	if c, _ := rpcCode(at.mcp(bot, "read_metrics", "read_metrics", `{"service":"checkout"}`, meta)); c != -32012 {
		t.Errorf("finished run still usable: %d", c)
	}
}
