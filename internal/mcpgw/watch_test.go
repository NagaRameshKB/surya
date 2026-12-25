package mcpgw_test

import (
	"context"
	"fmt"
	"slices"
	"strings"
	"testing"

	"github.com/NagaRameshKB/surya/internal/authz"
	"github.com/NagaRameshKB/surya/internal/runs"
	"github.com/NagaRameshKB/surya/internal/sentinel/supervise"
)

type fakeWatch struct {
	before, after supervise.Action
	err           error
	seen          []string
	output        string
}

func (w *fakeWatch) Before(_ context.Context, _ authz.Agent, c supervise.Call) (supervise.Action, error) {
	w.seen = append(w.seen, "before "+c.Tool+" "+c.Risk)
	return w.before, w.err
}

func (w *fakeWatch) After(_ context.Context, _ authz.Agent, c supervise.Call, output string, ok bool) (supervise.Action, error) {
	w.seen, w.output = append(w.seen, fmt.Sprintf("after %s approved=%v ok=%v", c.Tool, c.Approved, ok)), output
	return w.after, w.err
}

func TestSentinelDecidesOnExternalRuns(t *testing.T) {
	a := watcher(50)
	f, st, bot, start := evalFx(t, &a)
	st.is = runs.Evaluation{}
	w := &fakeWatch{before: supervise.Allow, after: supervise.Allow}
	f.gw.Watch = w
	run := start()
	n := 0
	call := func(tool, approval string) rpcOut {
		m := map[string]any{"arguments": map[string]any{"service": fmt.Sprint("s", n)}, "_meta.dev.surya/runId": run}
		if approval != "" {
			m["_meta.dev.surya/approvalId"] = approval
		}
		return f.send(bot, "demo-ops", "tools/call", tool, m, nil)
	}
	if o := call("read_metrics", ""); o.code() != 0 || !strings.Contains(w.output, "cpu=93%") || !strings.Contains(w.output, "cpu: 93") {
		t.Fatalf("read: %+v, scored %q", o.Error, w.output)
	}
	f.up.mode = "500"
	if o := call("read_metrics", ""); o.code() == 0 {
		t.Fatal("upstream failure hidden")
	}
	f.up.mode = ""
	if want := []string{
		"before demo-ops/read_metrics read", "after demo-ops/read_metrics approved=false ok=true",
		"before demo-ops/read_metrics read", "after demo-ops/read_metrics approved=false ok=false",
	}; !slices.Equal(w.seen, want) {
		t.Fatalf("asked %q", w.seen)
	}

	// Flagged: even a read waits for a person, once per call.
	w.before, n = supervise.Flag, 1
	made := f.up.calls
	o := call("read_metrics", "")
	id, _ := o.Error.Data["approvalId"].(string)
	if o.code() != -32010 || id == "" || f.up.calls != made {
		t.Fatalf("flagged read: %+v", o.Error)
	}
	if _, err := f.appr.Decide(f.ctx("dev", "bob", "", "hitl_reviewer"), id, true, ""); err != nil {
		t.Fatal(err)
	}
	if o := call("read_metrics", id); o.code() != 0 || w.seen[len(w.seen)-1] != "after demo-ops/read_metrics approved=true ok=true" {
		t.Fatalf("approved read: %+v %q", o.Error, w.seen)
	}

	// Quarantined before the call: it is not made. After it: the agent does not get the output.
	w.before, n, made = supervise.Quarantine, 2, f.up.calls
	if o := call("read_metrics", ""); o.code() != -32014 || o.Error.Data["scope"] != "run" || f.up.calls != made {
		t.Fatalf("quarantined: %+v", o.Error)
	}
	w.before, w.after, n = supervise.Allow, supervise.Quarantine, 3
	if o := call("read_metrics", ""); o.code() != -32014 || o.Result != nil || f.up.calls != made+1 {
		t.Fatalf("hijacking output handed over: %+v %v", o.Error, o.Result)
	}
	w.after, w.err, n, made = supervise.Allow, supervise.ErrUnavailable, 4, f.up.calls
	if o := call("read_metrics", ""); o.code() != -32013 || f.up.calls != made {
		t.Fatalf("not scored: %+v", o.Error)
	}

	// An evaluation run is graded instead, and an agent that SURYA runs has its own workflow.
	w.err, w.seen, n = nil, nil, 5
	st.is = runs.Evaluation{On: true}
	if o := call("read_metrics", ""); o.code() != 0 || len(w.seen) != 0 {
		t.Fatalf("evaluation run: %+v %q", o.Error, w.seen)
	}
}
