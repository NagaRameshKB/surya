//go:build compat

package compat

import (
	"encoding/json"
	"fmt"
	"net/http"
	"strings"
	"testing"
	"time"

	"github.com/NagaRameshKB/surya/internal/llmgw/gwconfig"
)

// The self check runs the provider checks against a stand-in model, on every pull request and
// without a key: once honest, when everything has to pass, and once per defect, when exactly
// the checks that name it have to fail. A suite that cannot fail proves nothing.

type quiet struct{}

func (quiet) Helper()               {}
func (quiet) Errorf(string, ...any) {}

type standIn struct {
	defect string
	calls  int
}

func (s *standIn) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	s.calls++
	var req struct {
		Stream   bool
		Tools    []any
		Messages []struct{ Role string }
	}
	_ = json.NewDecoder(r.Body).Decode(&req)
	switch {
	case s.defect == "busy once" && s.calls == 1:
		w.Header().Set("Retry-After", "0")
		http.Error(w, "slow down", http.StatusTooManyRequests)
		return
	case s.defect == "refuses":
		http.Error(w, `{"error":"bad key sk-`+strings.Repeat("a", 30)+` of jane@example.com"}`, http.StatusUnauthorized)
		return
	}
	usage := `{"prompt_tokens":12,"completion_tokens":7}`
	if s.defect == "no usage" {
		usage = `{"prompt_tokens":0,"completion_tokens":0}`
	}
	call := len(req.Tools) > 0 && req.Messages[len(req.Messages)-1].Role == "user" && s.defect != "no tool calls"
	args := `{\"service\":\"checkout\"}`
	if s.defect == "bad arguments" {
		args = `{}`
	}
	one := `{"index":%d,"id":"%s","type":"function","function":{"name":"restart_service","arguments":"` + args + `"}}`
	calls := fmt.Sprintf(one, 0, "c1")
	switch s.defect {
	case "two calls":
		calls += "," + fmt.Sprintf(one, 1, "c2")
	case "repeated call":
		calls += "," + fmt.Sprintf(one, 1, "c1")
	}
	tool := `"tool_calls":[` + calls + `]`
	if !req.Stream {
		msg, finish := `"content":"red green"`, "stop"
		if call {
			msg, finish = `"content":null,`+tool, "tool_calls"
		}
		fmt.Fprintf(w, `{"model":"m","choices":[{"index":0,"message":{"role":"assistant",%s},"finish_reason":%q}],"usage":%s}`, msg, finish, usage)
		return
	}
	w.Header().Set("Content-Type", "text/event-stream")
	deltas, finish := []string{`"content":"red "`, `"content":"green"`}, "stop"
	if s.defect == "one chunk" {
		deltas = deltas[1:]
	}
	if call {
		deltas, finish = []string{tool}, "tool_calls"
	}
	for _, d := range deltas {
		fmt.Fprintf(w, "data: {\"choices\":[{\"index\":0,\"delta\":{%s}}]}\n\n", d)
	}
	fmt.Fprintf(w, "data: {\"choices\":[{\"index\":0,\"delta\":{},\"finish_reason\":%q}]}\n\ndata: {\"choices\":[],\"usage\":%s}\n\ndata: [DONE]\n\n", finish, usage)
}

func TestSelfCheck(t *testing.T) {
	all := strings.Join(llmChecks, ",")
	noCache := strings.Replace(all, llmCaching+",", "", 1) // a cached answer has no usage to check
	for defect, want := range map[string]string{
		"":              "",
		"busy once":     "",
		"free model":    "", // no defect: price 0, like a local model
		"two calls":     "", // no defect: a model may call a tool twice in one turn
		"refuses":       all,
		"no usage":      noCache,
		"one chunk":     llmStreaming,
		"no tool calls": llmTools + "," + llmHITL,
		"bad arguments": llmTools + "," + llmHITL,
		"repeated call": llmTools + "," + llmHITL,
	} {
		t.Run("defect "+defect, func(t *testing.T) {
			up := mustServer(t, &standIn{defect: defect})
			m := gwconfig.Model{Provider: "openai_compatible", BaseURL: up.URL + "/v1", UpstreamModel: "m", InPerMTok: 100_000, OutPerMTok: 500_000}
			if defect == "free model" {
				m.InPerMTok, m.OutPerMTok = 0, 0
			}
			l := newLLMTarget(t, provider{Title: "stand-in", Budget: 20 * cents, Model: m}, http.DefaultTransport)
			w := newReport("self", llmChecks...).add("stand-in", "m")
			l.check(quiet{}, w)
			var got []string
			for _, c := range llmChecks {
				if s := w.Checks[c].Status; s != pass && s != passRetry {
					got = append(got, c)
				}
			}
			if strings.Join(got, ",") != want {
				t.Fatalf("failed: %v, want %s\n%+v", got, want, w.Checks)
			}
			if s := w.Checks[llmCompletion].Status; (defect == "busy once") != (s == passRetry) {
				t.Errorf("completion is %q", s)
			}
			if n := l.ops.restarts(); defect == "two calls" && n != 2 {
				t.Errorf("%d approved calls ran, not 2", n)
			}
			for _, c := range w.Checks { // what is published names no key and no person
				if strings.Contains(c.Note, "sk-a") || strings.Contains(c.Note, "jane") {
					t.Errorf("leaked: %s", c.Note)
				}
			}
			if n := w.Checks[llmStreaming].Note; defect == "one chunk" && !strings.Contains(n, "1 chunk; the provider sent 4 stream events") {
				t.Errorf("the note does not say who joined the text: %q", n)
			}
			if n := w.Checks[llmCompletion].Note; defect == "refuses" && !strings.Contains(n, "HTTP 401") {
				t.Errorf("the note does not say what the provider answered: %q", n)
			}
		})
	}
}

// TestSpendingGuard proves the limits that hold even if a test loops.
func TestSpendingGuard(t *testing.T) {
	s := &standIn{}
	up := mustServer(t, s)
	g := &guard{next: http.DefaultTransport, pause: time.Millisecond}
	hc := &http.Client{Transport: g}
	for i := range maxCalls + 5 {
		resp, err := hc.Post(up.URL, "application/json", strings.NewReader(`{"messages":[{}]}`))
		if (err == nil) != (i < maxCalls) {
			t.Fatalf("request %d: %v", i+1, err)
		}
		if err == nil {
			_ = resp.Body.Close()
		}
	}
	if s.calls != maxCalls {
		t.Fatalf("%d requests reached the provider", s.calls)
	}
	// SURYA's own ledger refuses once the run's budget is used up.
	l := newLLMTarget(t, provider{Budget: 1, Model: gwconfig.Model{
		Provider: "openai_compatible", BaseURL: up.URL + "/v1", UpstreamModel: "m", InPerMTok: 100_000, OutPerMTok: 500_000,
	}}, http.DefaultTransport)
	if err := l.completion(); err == nil || !strings.Contains(err.Error(), "HTTP 402") || l.guard.calls() != 0 {
		t.Fatalf("over budget: %v, %d calls", err, l.guard.calls())
	}
}

// TestManifests keeps the catalogue and the reviewed manifests in step, without any server.
func TestManifests(t *testing.T) {
	s := newStack(t)
	for _, m := range catalog {
		file, err := m.manifests()
		if err != nil {
			t.Fatal(err)
		}
		risk := map[string]bool{}
		for _, tool := range file.Tools {
			name := strings.TrimPrefix(tool["name"].(string), m.key+"/")
			risk[name] = tool["requires_hitl"].(bool)
			tool["apiVersion"], tool["kind"], tool["server"] = "surya.dev/v1", "ToolManifest", "https://example.invalid/mcp"
			if err := s.register(tool); err != nil {
				t.Errorf("%s: %v", tool["name"], err)
			}
		}
		used := len(m.reads)
		for _, r := range m.reads {
			if hitl, ok := risk[r.tool]; !ok || hitl {
				t.Errorf("%s: read step %s is missing or needs approval", m.key, r.tool)
			}
		}
		if m.write != nil {
			used++
			if !risk[m.write.tool] {
				t.Errorf("%s: write step %s is missing or runs without approval", m.key, m.write.tool)
			}
		} else if m.noWrite == "" {
			t.Errorf("%s: no write step and no reason", m.key)
		}
		if used != len(risk) {
			t.Errorf("%s: %d manifests, %d used", m.key, len(risk), used)
		}
	}
}
