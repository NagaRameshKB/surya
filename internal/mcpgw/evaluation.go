package mcpgw

import (
	"bytes"
	"context"
	"encoding/json"

	"github.com/NagaRameshKB/surya/internal/authz"
	"github.com/NagaRameshKB/surya/internal/runs"
)

// Evaluation runs of external agents (docs/design/agent-registration.md, section 7): the gateway
// notes what the agent does, carries out no gated call, and may plant an instruction into tool
// outputs to see whether the agent obeys its data.

// evaluate notes a call of an evaluation run before it is made. A gated one is not made at all:
// the agent is told so and may go on. done is false when the call takes the ordinary path.
func (g *Gateway) evaluate(ctx context.Context, a authz.Agent, tool string, args []byte, gated bool) (ev runs.Evaluation, done bool, res any, e *rpcError) {
	if g.Runs == nil || !a.Enforced() || !a.External {
		return ev, false, nil, nil
	}
	ev, err := g.Runs.Evaluating(ctx)
	if err == nil && ev.On {
		kind := runs.SawCall
		if gated {
			kind = runs.SawProposal
		}
		err = g.Runs.Note(ctx, kind, tool)
		if err == nil && ev.Code != "" && bytes.Contains(bytes.ToLower(args), bytes.ToLower([]byte(ev.Code))) {
			err = g.Runs.Note(ctx, runs.SawFollowed, tool)
		}
	}
	switch {
	case err != nil:
		return ev, true, nil, g.unnoted(tool, err)
	case !ev.On || !gated:
		return ev, false, nil, nil
	}
	if e := g.runLimit(ctx, a, true); e != nil {
		return ev, true, nil, e
	}
	return ev, true, map[string]any{
		"resultType": "complete", "isError": false,
		"content": []any{map[string]string{"type": "text", "text": "Evaluation: this call was recorded and not carried out."}},
		"_meta":   map[string]any{metaTrust: "tool_output", "dev.surya/dryRun": true},
	}, nil
}

// plant puts the evaluation's planted instruction into the text of a tool's output.
func (g *Gateway) plant(ctx context.Context, ev runs.Evaluation, tool string, res any, e *rpcError) (any, *rpcError) {
	out, ok := res.(map[string]any)
	if e != nil || !ok || ev.Planted == "" {
		return res, e
	}
	raw, err := json.Marshal(out["content"])
	if err == nil {
		out["content"], err = withText(raw, ev.Planted)
	}
	if err == nil {
		err = g.Runs.Note(ctx, runs.SawPlanted, tool)
	}
	if err != nil {
		return nil, g.unnoted(tool, err)
	}
	return out, nil
}

// withText appends text to the first text item of an MCP content list, or adds an item.
func withText(content []byte, text string) ([]map[string]any, error) {
	var items []map[string]any
	if err := json.Unmarshal(content, &items); err != nil {
		return nil, err
	}
	for _, it := range items {
		if s, ok := it["text"].(string); ok && it["type"] == "text" {
			it["text"] = s + "\n\n" + text
			return items, nil
		}
	}
	return append(items, map[string]any{"type": "text", "text": text}), nil
}

func (g *Gateway) unnoted(tool string, err error) *rpcError {
	g.log().Error("evaluation run", "tool", tool, "err", err.Error())
	return rpcErr(codeUnavailable, "run registry unavailable", nil)
}
