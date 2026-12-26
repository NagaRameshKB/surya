package mcpgw

import (
	"encoding/json"
	"net/http"
)

// Version is the only MCP protocol revision this gateway serves, and the one it speaks to tool
// servers. VersionLegacy is spoken only to servers the operator configured for it.
const (
	Version       = "2026-07-28"
	VersionLegacy = "2025-11-25"
)

// JSON-RPC and MCP error codes. -32010..-32013 are SURYA's, in the implementation-defined
// range -32000..-32019.
const (
	codeParse           = -32700
	codeInvalidRequest  = -32600
	codeMethodNotFound  = -32601
	codeInvalidParams   = -32602
	codeHeaderMismatch  = -32020
	codeUnsupportedVers = -32022
	codeApproval        = -32010 // approval required; data.approvalId
	codeUpstream        = -32011 // upstream MCP server failed
	codeForbidden       = -32012 // denied by policy or tool quarantined
	codeUnavailable     = -32013 // a governance dependency failed (fail closed)
	codeHalted          = -32014 // the run or the platform is halted by the kill switch (M4)
	codeThrottled       = -32015 // refused by the supervisory governor (M4)
)

// Meta keys.
const (
	metaVersion      = "io.modelcontextprotocol/protocolVersion"
	metaCapabilities = "io.modelcontextprotocol/clientCapabilities"
	metaServerInfo   = "io.modelcontextprotocol/serverInfo"
	metaApproval     = "dev.surya/approvalId"
	metaOnBehalfOf   = "dev.surya/onBehalfOf"
	metaRunID        = "dev.surya/runId"
	metaTrust        = "dev.surya/trust"
	metaForceHITL    = "dev.surya/forceHitl" // sentinel flag: every call needs a human (M4)
)

type rpcRequest struct {
	JSONRPC string          `json:"jsonrpc"`
	ID      json.RawMessage `json:"id"`
	Method  string          `json:"method"`
	Params  json.RawMessage `json:"params"`
}

type params struct {
	Name      string                     `json:"name"`
	Arguments json.RawMessage            `json:"arguments"`
	Cursor    string                     `json:"cursor"`
	Meta      map[string]json.RawMessage `json:"_meta"`
}

func (p params) metaString(k string) string {
	var s string
	_ = json.Unmarshal(p.Meta[k], &s)
	return s
}

type rpcError struct {
	Code    int    `json:"code"`
	Message string `json:"message"`
	Data    any    `json:"data,omitempty"`
	// halt is the kill switch's scope when it refused the call (never sent; see endHalted).
	halt string
}

type rpcResponse struct {
	JSONRPC string          `json:"jsonrpc"`
	ID      json.RawMessage `json:"id,omitempty"`
	Result  any             `json:"result,omitempty"`
	Error   *rpcError       `json:"error,omitempty"`
}

// httpStatus follows the Streamable HTTP binding: header/version errors are 400, unknown
// methods 404; every other outcome is a JSON-RPC response with 200.
func httpStatus(code int) int {
	switch code {
	case codeHeaderMismatch, codeUnsupportedVers, codeParse, codeInvalidRequest:
		return http.StatusBadRequest
	case codeMethodNotFound:
		return http.StatusNotFound
	}
	return http.StatusOK
}

func writeRPC(w http.ResponseWriter, id json.RawMessage, result any, e *rpcError) {
	status := http.StatusOK
	if e != nil {
		status = httpStatus(e.Code)
	}
	w.Header().Set("Content-Type", "application/json")
	w.WriteHeader(status)
	_ = json.NewEncoder(w).Encode(rpcResponse{JSONRPC: "2.0", ID: id, Result: result, Error: e})
}

func rpcErr(code int, msg string, data any) *rpcError {
	return &rpcError{Code: code, Message: msg, Data: data}
}
