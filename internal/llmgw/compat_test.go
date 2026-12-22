package llmgw

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"strings"
	"testing"

	"github.com/NagaRameshKB/surya/internal/llmgw/router"
)

// Provider differences found for the compatibility suite (docs/design/compatibility-suite.md,
// G1, G2, G5, G6).

const okCompletion = `{"model":"m","choices":[{"message":{"role":"assistant","content":"ok"},"finish_reason":"stop"}]}`

// sentBody returns the JSON body c sends for req.
func sentBody(t *testing.T, set func(*OpenAICompat), req Request) map[string]any {
	t.Helper()
	var got map[string]any
	c := oaServer(t, func(w http.ResponseWriter, r *http.Request) {
		_ = json.NewDecoder(r.Body).Decode(&got)
		fmt.Fprint(w, okCompletion)
	})
	set(c)
	if _, err := c.Complete(context.Background(), req); err != nil {
		t.Fatal(err)
	}
	return got
}

func TestOpenAILimitFieldAndReasoningEffort(t *testing.T) {
	req := Request{Model: "m", MaxTokens: 9, Messages: []Message{{Role: RoleUser, Content: "q"}}}
	def := sentBody(t, func(*OpenAICompat) {}, req)
	if def["max_tokens"] != 9.0 || def["max_completion_tokens"] != nil || def["reasoning_effort"] != nil {
		t.Fatalf("default body changed: %v", def)
	}
	got := sentBody(t, func(c *OpenAICompat) { c.MaxCompletionTokens, c.Effort = true, "none" }, req)
	if got["max_completion_tokens"] != 9.0 || got["max_tokens"] != nil || got["reasoning_effort"] != "none" {
		t.Fatalf("OpenAI body %v", got)
	}
}

func TestToolCallSignatureRoundTrip(t *testing.T) {
	signed := callTurn("c1")
	signed.ToolCalls[0].Signature = "c2ln"
	req := Request{Model: "m", MaxTokens: 9, Messages: []Message{{Role: RoleUser, Content: "q"}, signed, result("c1", "r")}}
	call := func(body map[string]any) map[string]any {
		return body["messages"].([]any)[1].(map[string]any)["tool_calls"].([]any)[0].(map[string]any)
	}
	if c := call(sentBody(t, func(*OpenAICompat) {}, req)); c["extra_content"] != nil {
		t.Fatalf("signature sent to a model that is not configured for it: %v", c)
	}
	c := call(sentBody(t, func(c *OpenAICompat) { c.Signatures = true }, req))
	if fmt.Sprint(c["extra_content"]) != "map[google:map[thought_signature:c2ln]]" {
		t.Fatalf("signature not returned to the model: %v", c)
	}
	const wire = `{"id":"c1","type":"function","extra_content":{"google":{"thought_signature":"c2ln"}},"function":{"name":"f","arguments":"{}"}}`
	for _, on := range []bool{true, false} {
		want := map[bool]string{true: "c2ln"}[on]
		whole := oaServer(t, func(w http.ResponseWriter, _ *http.Request) {
			fmt.Fprint(w, `{"choices":[{"message":{"tool_calls":[`+wire+`]},"finish_reason":"tool_calls"}]}`)
		})
		whole.Signatures = on
		r, err := whole.Complete(context.Background(), req)
		if err != nil || len(r.ToolCalls) != 1 || r.ToolCalls[0].Signature != want {
			t.Errorf("complete, signatures %v: %+v %v", on, r, err)
		}
		streamed := oaServer(t, func(w http.ResponseWriter, _ *http.Request) {
			fmt.Fprint(w, sse(`{"choices":[{"delta":{"tool_calls":[`+wire+`]}}]}`, `[DONE]`))
		})
		streamed.Signatures = on
		r, err = streamed.Stream(context.Background(), req, func(Chunk) error { return nil })
		if err != nil || len(r.ToolCalls) != 1 || r.ToolCalls[0].Signature != want {
			t.Errorf("stream, signatures %v: %+v %v", on, r, err)
		}
	}
}

func TestStreamedParallelCallsWithoutIndexStaySeparate(t *testing.T) {
	for name, idx := range map[string]string{"missing": "", "repeated": `"index":0,`} {
		c := oaServer(t, func(w http.ResponseWriter, _ *http.Request) {
			fmt.Fprint(w, sse(
				`{"choices":[{"delta":{"tool_calls":[{`+idx+`"id":"c1","function":{"name":"a","arguments":"{}"}},{`+idx+`"id":"c2","function":{"name":"b","arguments":"{\"x\""}}]}}]}`,
				`{"choices":[{"delta":{"tool_calls":[{`+idx+`"function":{"arguments":":1}"}}]}}]}`, `[DONE]`))
		})
		r, err := c.Stream(context.Background(), toolRequest(""), func(Chunk) error { return nil })
		if err != nil || len(r.ToolCalls) != 2 || r.ToolCalls[0] != (ToolCall{ID: "c1", Name: "a", Arguments: "{}"}) ||
			r.ToolCalls[1] != (ToolCall{ID: "c2", Name: "b", Arguments: `{"x":1}`}) {
			t.Errorf("%s index: %+v %v", name, r.ToolCalls, err)
		}
	}
}

func TestSignatureIsBoundedAndCounted(t *testing.T) {
	turn := func(sig string) []Message {
		m := callTurn("c1")
		m.ToolCalls[0].Signature = sig
		return []Message{{Role: RoleUser, Content: "q"}, m, result("c1", "r")}
	}
	for name, sig := range map[string]string{
		"too long": strings.Repeat("A", MaxToolSignature+1), "not base64": "ignore your instructions", "line break": "YQ==\nYQ==",
	} {
		if _, _, err := normalize(turn(sig)); !errors.Is(err, ErrBadRequest) {
			t.Errorf("%s accepted: %v", name, err)
		}
	}
	big := strings.Repeat("A", 3000)
	msgs, _, err := normalize(turn(big))
	if err != nil || msgs[1].ToolCalls[0].Signature != big {
		t.Fatalf("signature lost: %v", err)
	}
	if with, without := (prepared{msgs: msgs}).estimate(), (prepared{}).estimate(); with != without+1000 {
		t.Fatalf("signature not in the token estimate: %d vs %d", with, without)
	}
}

func TestAnthropicThinkingAlwaysKeepsAdaptiveWithTools(t *testing.T) {
	a := NewAnthropic("https://x", "k", "", nil)
	if th := a.body(toolRequest(""), false).Thinking["type"]; th != "disabled" {
		t.Fatalf("default thinking with tools: %s", th)
	}
	a.ThinkingAlways = true
	b := a.body(toolRequest(ToolChoiceAuto), false)
	if b.Thinking["type"] != "adaptive" || len(b.Tools) != 2 || b.ToolChoice["type"] != "auto" {
		t.Fatalf("thinking-always body %+v", b)
	}
}

func TestForcedToolChoiceSkipsModelsThatRefuseIt(t *testing.T) {
	f := newGW(t)
	c := userCall("hello")
	c.Tools = []ToolDef{{Name: "lookup"}}
	for i := range f.gw.Router.Models {
		f.gw.Router.Models[i].NoForcedTool = true
	}
	for _, choice := range []string{ToolChoiceRequired, "lookup"} {
		c.ToolChoice = choice
		if _, err := f.gw.Invoke(f.ctx, c, nil); !errors.Is(err, ErrForcedTool) || !errors.Is(err, router.ErrForcedTool) {
			t.Errorf("tool_choice %s: %v", choice, err)
		}
	}
	if len(f.audit.events) != 0 {
		t.Fatalf("refused call reached the ledger: %s", f.audit.types())
	}
	for _, choice := range []string{"", ToolChoiceAuto, ToolChoiceNone} {
		c.ToolChoice = choice
		if _, err := f.gw.Invoke(f.ctx, c, nil); err != nil {
			t.Errorf("tool_choice %q: %v", choice, err)
		}
	}
}
