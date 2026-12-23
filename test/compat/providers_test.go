//go:build compat

package compat

import (
	"net/http"
	"net/http/httptest"
	"os"
	"testing"

	"github.com/NagaRameshKB/surya/internal/llmgw/gwconfig"
)

// The columns of the provider matrix.
const (
	llmCompletion = "Completion"
	llmStreaming  = "Streaming"
	llmTools      = "Tool calls"
	llmFailover   = "Failover"
	llmCaching    = "Caching"
	llmHITL       = "Human approval"
)

var llmChecks = []string{llmCompletion, llmStreaming, llmTools, llmFailover, llmCaching, llmHITL}

// provider is one row of the provider matrix. Prices and settings follow the providers' own
// documentation (docs/runbooks/compatibility.md says how to change them).
type provider struct {
	Title     string
	Model     gwconfig.Model
	KeyEnv    string
	URLEnv    string // variable with the base URL, for a server that this run starts
	Auto      bool   // the model cannot be forced to call a tool, so it is asked to
	ToolsOnly bool   // the provider's other row covers the rest
	Budget    int64  // micro-USD that SURYA's own ledger lets one run spend
}

const cents = 10_000 // micro-USD

var providers = []provider{
	{
		Title: "OpenAI", KeyEnv: "OPENAI_API_KEY", Budget: 20 * cents,
		Model: gwconfig.Model{
			Provider: "openai_compatible", BaseURL: "https://api.openai.com/v1", UpstreamModel: "gpt-6-luna",
			MaxTokensField: "max_completion_tokens", Effort: "none", InPerMTok: 100_000, OutPerMTok: 500_000,
		},
	},
	{
		Title: "Google Gemini", KeyEnv: "GEMINI_API_KEY", Budget: 20 * cents,
		Model: gwconfig.Model{
			Provider: "openai_compatible", BaseURL: "https://generativelanguage.googleapis.com/v1beta/openai",
			UpstreamModel: "gemini-3.5-flash-lite", ToolCallSignatures: true, InPerMTok: 300_000, OutPerMTok: 2_500_000,
		},
	},
	{
		Title: "Anthropic", KeyEnv: "ANTHROPIC_API_KEY", Budget: 10 * cents,
		Model: gwconfig.Model{
			Provider: "anthropic", BaseURL: "https://api.anthropic.com", UpstreamModel: "claude-haiku-5-5",
			InPerMTok: 100_000, OutPerMTok: 500_000,
		},
	},
	{ // a model that cannot turn thinking off or be forced to call a tool
		Title: "Anthropic", KeyEnv: "ANTHROPIC_API_KEY", Budget: 10 * cents, Auto: true, ToolsOnly: true,
		Model: gwconfig.Model{
			Provider: "anthropic", BaseURL: "https://api.anthropic.com", UpstreamModel: "claude-sonnet-5-5",
			Thinking: "always", InPerMTok: 2_000_000, OutPerMTok: 10_000_000,
		},
	},
	{
		Title: "Ollama (local)", URLEnv: "COMPAT_OLLAMA_URL", Budget: 1 * cents, Auto: true,
		Model: gwconfig.Model{Provider: "openai_compatible", UpstreamModel: "qwen3:1.7b", Effort: "none"},
	},
	{
		Title: "vLLM (local)", URLEnv: "COMPAT_VLLM_URL", Budget: 1 * cents,
		Model: gwconfig.Model{Provider: "openai_compatible", UpstreamModel: "qwen3-1.7b", Effort: "none"},
	},
}

// group is the value of COMPAT_PROVIDERS that runs p: each has its own job in the workflow.
func (p provider) group() string {
	switch p.URLEnv {
	case "COMPAT_OLLAMA_URL":
		return "ollama"
	case "COMPAT_VLLM_URL":
		return "vllm"
	}
	return "hosted"
}

// resultFiles names the result file of each group; without a group, all rows go into llm.json.
var resultFiles = map[string]string{"": "llm", "hosted": "llm", "ollama": "llm-local", "vllm": "llm-vllm"}

// TestProviders runs every provider whose key is present. The others are "not run", never "pass".
func TestProviders(t *testing.T) {
	which := os.Getenv("COMPAT_PROVIDERS")
	suite, ok := resultFiles[which]
	if !ok {
		t.Fatalf("COMPAT_PROVIDERS=%q: want hosted, ollama, vllm or nothing for all", which)
	}
	rep := newReport(suite, llmChecks...)
	for _, p := range providers {
		if which != "" && which != p.group() {
			continue
		}
		w := rep.add(p.Title, p.Model.UpstreamModel)
		t.Run(p.Title+"/"+p.Model.UpstreamModel, func(t *testing.T) {
			if p.URLEnv != "" {
				p.Model.BaseURL = os.Getenv(p.URLEnv)
			}
			switch {
			case p.KeyEnv != "" && os.Getenv(p.KeyEnv) == "":
				w.skip(notRun, "no key", llmChecks...)
				t.Skipf("%s is not set", p.KeyEnv)
			case p.Model.BaseURL == "":
				w.skip(notRun, "not started", llmChecks...)
				t.Skipf("%s is not set", p.URLEnv)
			}
			w.skip(failed, "the gateway did not start", llmChecks...) // until a check says otherwise
			newLLMTarget(t, p, http.DefaultTransport).check(t, w)
		})
	}
	rep.write(t)
}

// check runs the provider's row, cheapest checks first.
func (l *llmTarget) check(t reporter, w *row) {
	checks := map[string]func() error{
		llmCompletion: l.completion, llmStreaming: l.streaming, llmTools: l.tools,
		llmFailover: l.failover, llmCaching: l.caching, llmHITL: l.hitl,
	}
	for _, name := range llmChecks {
		if l.p.ToolsOnly && name != llmTools {
			w.skip(notApply, "see the provider's other model", name)
			continue
		}
		l.guard.reset()
		w.run(t, name, func() error { return l.guard.explain(checks[name]()) })
		if c := w.Checks[name]; c.Status == pass && l.guard.retried() {
			w.Checks[name] = cell{Status: passRetry}
		}
	}
}

// mustServer is an httptest server that stops with the test.
func mustServer(t *testing.T, h http.Handler) *httptest.Server {
	t.Helper()
	s := httptest.NewServer(h)
	t.Cleanup(s.Close)
	return s
}
