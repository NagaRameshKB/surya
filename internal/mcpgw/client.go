package mcpgw

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"net/http"
	"net/http/httptest"
)

// LocalClient calls the gateway in-process with the caller's context, so an agent run's
// tool calls take exactly the enforced path an external MCP client would.
type LocalClient struct{ GW http.Handler }

// CallResult is the gateway's answer to one tools/call.
type CallResult struct {
	Text       string // concatenated text content, untrusted
	IsError    bool
	ApprovalID string // set when the call is waiting for a human approval
}

// ErrDenied wraps every non-approval JSON-RPC error.
var ErrDenied = errors.New("mcpgw: tool call refused")

// CallTool sends tools/call for server/tool. meta carries dev.surya/* keys.
func (c LocalClient) CallTool(ctx context.Context, server, tool string, args json.RawMessage,
	meta map[string]string,
) (CallResult, error) {
	m := map[string]any{metaVersion: Version, metaCapabilities: map[string]any{}}
	for k, v := range meta {
		m[k] = v
	}
	body, err := json.Marshal(map[string]any{
		"jsonrpc": "2.0", "id": 1, "method": "tools/call",
		"params": map[string]any{"name": tool, "arguments": args, "_meta": m},
	})
	if err != nil {
		return CallResult{}, err
	}
	r := httptest.NewRequestWithContext(ctx, http.MethodPost, "/mcp/"+server, bytes.NewReader(body))
	r.SetPathValue("server", server)
	r.Header.Set("MCP-Protocol-Version", Version)
	r.Header.Set("Mcp-Method", "tools/call")
	r.Header.Set("Mcp-Name", tool)
	rec := httptest.NewRecorder()
	c.GW.ServeHTTP(rec, r)
	var out struct {
		Result struct {
			Content []struct {
				Type string `json:"type"`
				Text string `json:"text"`
			} `json:"content"`
			IsError bool `json:"isError"`
		} `json:"result"`
		Error *rpcError `json:"error"`
	}
	if err := json.Unmarshal(rec.Body.Bytes(), &out); err != nil {
		return CallResult{}, err
	}
	if out.Error != nil {
		if out.Error.Code == codeApproval {
			data, _ := out.Error.Data.(map[string]any)
			id, _ := data["approvalId"].(string)
			return CallResult{ApprovalID: id}, nil
		}
		return CallResult{}, errors.Join(ErrDenied, errors.New(out.Error.Message))
	}
	res := CallResult{IsError: out.Result.IsError}
	var b bytes.Buffer
	for _, c := range out.Result.Content {
		if c.Type == "text" {
			b.WriteString(c.Text)
			b.WriteByte('\n')
		}
	}
	res.Text = b.String()
	return res, nil
}
