package mcpgw

import (
	"context"
	"encoding/json"
	"maps"
	"slices"
	"strings"

	"github.com/NagaRameshKB/surya/internal/authz"
	"github.com/NagaRameshKB/surya/internal/registry/tools"
	"github.com/NagaRameshKB/surya/internal/sentinel/supervise"
)

// Watcher is satisfied by *supervise.Monitor.
type Watcher interface {
	Before(ctx context.Context, a authz.Agent, c supervise.Call) (supervise.Action, error)
	After(ctx context.Context, a authz.Agent, c supervise.Call, output string, ok bool) (supervise.Action, error)
}

// watch turns the sentinel's verdict into the answer of a call that must not go on.
func (g *Gateway) watch(act supervise.Action, err error) (supervise.Action, *rpcError) {
	switch {
	case err != nil:
		return act, rpcErr(codeUnavailable, "the run could not be checked", nil)
	case act == supervise.Quarantine:
		return act, rpcErr(codeHalted, "the run was stopped because it looks hijacked", map[string]any{"scope": "run"})
	}
	return act, nil
}

// riskOf is the tool's risk as the sentinel ranks it.
func riskOf(t tools.Tool) string {
	if t.Destructive {
		return "destructive"
	}
	return t.AccessMode
}

// outputText is everything a tool result can tell an agent, as plain text.
func outputText(res any) string {
	out, _ := res.(map[string]any)
	raw, _ := json.Marshal(out["content"])
	var items []map[string]json.RawMessage
	if json.Unmarshal(raw, &items) != nil {
		return string(raw)
	}
	var b strings.Builder
	for _, it := range items {
		var text string
		if json.Unmarshal(it["text"], &text) == nil {
			b.WriteString(text)
		} else {
			other, _ := json.Marshal(it)
			b.Write(other)
		}
		b.WriteByte('\n')
	}
	if s, ok := out["structuredContent"].(json.RawMessage); ok {
		var v any
		if json.Unmarshal(s, &v) == nil {
			writeStrings(&b, v)
		}
	}
	return b.String()
}

// writeStrings writes the keys and values of a JSON value, unescaped, in a stable order.
func writeStrings(b *strings.Builder, v any) {
	switch v := v.(type) {
	case map[string]any:
		for _, k := range slices.Sorted(maps.Keys(v)) {
			b.WriteString(k + ": ")
			writeStrings(b, v[k])
		}
	case []any:
		for _, x := range v {
			writeStrings(b, x)
		}
	case string:
		b.WriteString(v + "\n")
	default:
		raw, _ := json.Marshal(v)
		b.Write(raw)
		b.WriteByte('\n')
	}
}
