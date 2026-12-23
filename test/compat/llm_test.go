//go:build compat

package compat

import (
	"bufio"
	"bytes"
	"context"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"os"
	"strings"
	"testing"
	"time"

	"github.com/NagaRameshKB/surya/internal/llmgw/gwconfig"
)

const (
	gwAud     = "surya-gw"
	modelName = "under-test"
	deadName  = "dead"
	maxTokens = 1024 // some models think before they answer
)

// llmTarget is surya-gw with one provider, and surya-agentgw for the approval check.
type llmTarget struct {
	*stack
	p     provider
	url   string
	guard *guard
	ops   *opsServer
	agent string
}

func newLLMTarget(t *testing.T, p provider, next http.RoundTripper) *llmTarget {
	t.Helper()
	l := &llmTarget{stack: newStack(t), p: p, guard: &guard{next: next, pause: 5 * time.Second}}
	if _, err := l.db.Admin.Exec(context.Background(), `INSERT INTO surya.llm_budgets (tenant_id, environment_id,
		period_start, limit_micro_usd) VALUES ($1, $2, date_trunc('month', now() at time zone 'utc')::date, $3)`,
		l.tid, l.eid, p.Budget); err != nil {
		t.Fatal(err)
	}
	m := p.Model
	m.Name, m.Tier, m.ContextWindow, m.APIKeyEnv = modelName, "small", 32000, p.KeyEnv
	// Tool results are untrusted, and SURYA sends those only to models marked as hardened. The
	// mark is this suite's way to reach the model; it says nothing about the model's security.
	m.InjectionHardened = true
	dead := gwconfig.Model{ // free, so the router tries it first; nothing listens on port 1
		Name: deadName, Provider: "openai_compatible", BaseURL: "http://127.0.0.1:1/v1", UpstreamModel: "none",
		Tier: "small", ContextWindow: 32000, InjectionHardened: true,
	}
	var cfg gwconfig.Config
	cfg.KEKEnv, cfg.CacheKeyEnv, cfg.CommitSHA = "COMPAT_KEK", "COMPAT_CACHE_KEY", strings.Repeat("c", 40)
	cfg.Cache.Enabled, cfg.Cache.TTLSeconds = true, 600
	cfg.Router.MaxTokensCap = maxTokens
	cfg.Models = []gwconfig.Model{dead, m} // first also when both are free
	key := base64.StdEncoding.EncodeToString(bytes.Repeat([]byte("k"), 32))
	h, err := gwconfig.Build(context.Background(), cfg, gwconfig.Deps{
		DB: l.db.App, Authn: l.authn(gwAud), Halt: l.rig.Plane.State, Gov: l.rig.Plane.Bus,
		HTTP: &http.Client{Transport: l.guard, Timeout: 3 * time.Minute},
		Getenv: func(k string) string {
			if k == p.KeyEnv {
				return os.Getenv(k)
			}
			return key
		},
	})
	if err != nil {
		t.Fatal(err)
	}
	l.url = mustServer(t, h).URL
	if !p.ToolsOnly {
		l.ops = newOpsServer(t)
		l.agent = l.agentGateway([]string{"  - {name: compat-ops, credential: none}\n"}, l.ops.Client())
		if err := l.register(l.ops.manifest()); err != nil {
			t.Fatal(err)
		}
	}
	return l
}

type message struct {
	Role       string     `json:"role"`
	Content    *string    `json:"content"`
	ToolCallID string     `json:"tool_call_id,omitempty"`
	ToolCalls  []toolCall `json:"tool_calls,omitempty"`
}

type toolCall struct {
	Index    int    `json:"-"`
	ID       string `json:"id"`
	Type     string `json:"type"`
	Function struct {
		Name      string `json:"name"`
		Arguments string `json:"arguments"`
	} `json:"function"`
	Extra json.RawMessage `json:"extra_content,omitempty"` // Gemini's signature, returned unchanged
}

type usage struct {
	In  int64 `json:"prompt_tokens"`
	Out int64 `json:"completion_tokens"`
}

// answer is one model turn, collected from a JSON body or from a stream.
type answer struct {
	message
	finish string
	usage  usage
	cache  string // X-Surya-Cache
	served string // X-Surya-Served-Model
	chunks int    // stream events that carried text
	done   bool   // the stream ended with [DONE]
}

func (a answer) text() string {
	if a.Content == nil {
		return ""
	}
	return *a.Content
}

func says(role, text string) message { return message{Role: role, Content: &text} }

// ask sends one turn through surya-gw.
func (l *llmTarget) ask(model string, stream bool, body map[string]any) (answer, error) {
	req := map[string]any{"model": model, "max_tokens": maxTokens, "stream": stream}
	if stream {
		req["stream_options"] = map[string]any{"include_usage": true}
	}
	for k, v := range body {
		req[k] = v
	}
	status, hdr, raw, err := post(l.url+"/v1/chat/completions", l.token(gwAud, "alice", "operator"), req, nil)
	if err != nil {
		return answer{}, err
	}
	if status != http.StatusOK {
		return answer{}, fmt.Errorf("surya-gw answered HTTP %d %s", status, raw)
	}
	a := answer{cache: hdr.Get("X-Surya-Cache"), served: hdr.Get("X-Surya-Served-Model")}
	if stream {
		return a, a.fromStream(raw)
	}
	var out struct {
		Choices []struct {
			Message message `json:"message"`
			Finish  string  `json:"finish_reason"`
		} `json:"choices"`
		Usage usage `json:"usage"`
	}
	if err := json.Unmarshal(raw, &out); err != nil || len(out.Choices) != 1 {
		return a, fmt.Errorf("not one choice in the answer (%v)", err)
	}
	a.message, a.finish, a.usage = out.Choices[0].Message, out.Choices[0].Finish, out.Usage
	return a, nil
}

func (a *answer) fromStream(raw []byte) error {
	var text strings.Builder
	sc := bufio.NewScanner(bytes.NewReader(raw))
	sc.Buffer(nil, 1<<20)
	for sc.Scan() {
		data, ok := strings.CutPrefix(sc.Text(), "data: ")
		if !ok {
			continue
		}
		if data == "[DONE]" {
			a.done = true
			continue
		}
		var ev struct {
			Choices []struct {
				Delta struct {
					Content   string `json:"content"`
					ToolCalls []struct {
						Index int `json:"index"`
						toolCall
					} `json:"tool_calls"`
				} `json:"delta"`
				Finish string `json:"finish_reason"`
			} `json:"choices"`
			Usage *usage          `json:"usage"`
			Error json.RawMessage `json:"error"`
		}
		if err := json.Unmarshal([]byte(data), &ev); err != nil {
			return errors.New("a stream event is not JSON")
		}
		if len(ev.Error) > 0 {
			return fmt.Errorf("the stream broke: %s", ev.Error)
		}
		if ev.Usage != nil {
			a.usage = *ev.Usage
		}
		for _, c := range ev.Choices {
			if c.Delta.Content != "" {
				a.chunks++
				text.WriteString(c.Delta.Content)
			}
			for _, d := range c.Delta.ToolCalls {
				a.addDelta(d.Index, d.toolCall)
			}
			if c.Finish != "" {
				a.finish = c.Finish
			}
		}
	}
	s := text.String()
	a.message.Role, a.message.Content = "assistant", &s
	return sc.Err()
}

// addDelta joins the pieces of a streamed tool call, as every OpenAI client does.
func (a *answer) addDelta(index int, d toolCall) {
	for i := range a.ToolCalls {
		if a.ToolCalls[i].Index == index {
			a.ToolCalls[i].Function.Arguments += d.Function.Arguments
			if len(d.Extra) > 0 {
				a.ToolCalls[i].Extra = d.Extra
			}
			return
		}
	}
	d.Index = index
	a.ToolCalls = append(a.ToolCalls, d)
}
