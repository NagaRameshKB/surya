//go:build compat

package compat

import (
	"encoding/json"
	"fmt"
)

// JSON-RPC codes of surya-agentgw that this suite expects (internal/mcpgw/protocol.go).
const (
	codeInvalidParams = -32602
	codeApproval      = -32010
)

type rpcReply struct {
	Result struct {
		Content json.RawMessage `json:"content"`
		IsError bool            `json:"isError"`
		Tools   []struct {
			Name string `json:"name"`
		} `json:"tools"`
	} `json:"result"`
	Error *struct {
		Code    int    `json:"code"`
		Message string `json:"message"`
		Data    struct {
			ApprovalID string `json:"approvalId"`
		} `json:"data"`
	} `json:"error"`
}

func (r rpcReply) code() int {
	if r.Error == nil {
		return 0
	}
	return r.Error.Code
}

// ok is nil for a successful tool result.
func (r rpcReply) ok() error {
	if r.Error != nil {
		return fmt.Errorf("gateway answered %d: %s", r.Error.Code, r.Error.Message)
	}
	if r.Result.IsError {
		return fmt.Errorf("the tool reported an error: %s", r.Result.Content)
	}
	if len(r.Result.Content) == 0 {
		return fmt.Errorf("no content in the tool result")
	}
	return nil
}

// mcpClient calls one tool server through surya-agentgw as an ordinary MCP client.
type mcpClient struct {
	s      *stack
	url    string // surya-agentgw
	server string
}

func (c mcpClient) do(method, tool string, args any, approval string) (rpcReply, error) {
	meta := map[string]any{
		"io.modelcontextprotocol/protocolVersion":    "2026-07-28",
		"io.modelcontextprotocol/clientCapabilities": map[string]any{},
	}
	if approval != "" {
		meta["dev.surya/approvalId"] = approval
	}
	params := map[string]any{"_meta": meta}
	hdr := map[string]string{"MCP-Protocol-Version": "2026-07-28", "Mcp-Method": method}
	if tool != "" {
		params["name"], params["arguments"], hdr["Mcp-Name"] = tool, args, tool
	}
	var out rpcReply
	status, _, raw, err := post(c.url+"/mcp/"+c.server, c.s.token(agentAud, "alice", "operator"),
		map[string]any{"jsonrpc": "2.0", "id": 1, "method": method, "params": params}, hdr)
	if err != nil {
		return out, err
	}
	if err := json.Unmarshal(raw, &out); err != nil {
		return out, fmt.Errorf("gateway answered HTTP %d without JSON", status)
	}
	return out, nil
}

// gated calls a tool that needs a human and proves the whole pause: nothing reaches the server
// before the approval, the approved call runs once, and the approval cannot be used again.
func (c mcpClient) gated(tool string, args any, forwarded func() int) (rpcReply, error) {
	before := forwarded()
	r, err := c.do("tools/call", tool, args, "")
	if err != nil {
		return r, err
	}
	if r.code() != codeApproval || r.Error.Data.ApprovalID == "" {
		return r, fmt.Errorf("the call did not pause for approval (code %d)", r.code())
	}
	id := r.Error.Data.ApprovalID
	if n := forwarded(); n != before {
		return r, fmt.Errorf("the server was called before the approval")
	}
	status, _, _, err := post(c.url+"/v1/approvals/"+id+"/decision", c.s.token(agentAud, "bob", "hitl_reviewer"),
		map[string]any{"approve": true, "reason": "compatibility suite"}, nil)
	if err != nil || status != 200 {
		return r, fmt.Errorf("approval answered HTTP %d (%v)", status, err)
	}
	done, err := c.do("tools/call", tool, args, id)
	if err != nil {
		return done, err
	}
	if err := done.ok(); err != nil {
		return done, err
	}
	if again, err := c.do("tools/call", tool, args, id); err != nil || again.code() != codeApproval {
		return done, fmt.Errorf("an approval worked twice (code %d, %v)", again.code(), err)
	}
	if n := forwarded(); n != before+1 {
		return done, fmt.Errorf("the approved call ran %d times", n-before)
	}
	return done, nil
}
