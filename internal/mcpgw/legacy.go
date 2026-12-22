package mcpgw

import (
	"context"
	"encoding/json"
	"fmt"
	"net/http"
	"regexp"
	"time"
)

// Tool servers that speak MCP 2025-11-25 (docs/design/compatibility-suite.md, G4). Every
// governed call opens its own session and closes it again, so the gateway stays stateless and
// no two callers ever share one.

const sessionHeader = "Mcp-Session-Id"

// closeTimeout bounds the DELETE that ends a session.
const closeTimeout = 2 * time.Second

var sessionRE = regexp.MustCompile(`^[\x21-\x7e]{1,1000}$`) // visible ASCII, as specified

// doLegacy runs initialize, the request and the session's DELETE. The gateway offers no client
// capabilities, so the server has nothing to ask of it.
func (u *Upstream) doLegacy(ctx context.Context, c UpstreamCall) (json.RawMessage, error) {
	raw, hdr, err := u.send(ctx, http.MethodPost, c, http.Header{}, map[string]any{
		"jsonrpc": "2.0", "id": rpcID, "method": "initialize", "params": map[string]any{
			"protocolVersion": VersionLegacy, "capabilities": map[string]any{}, "clientInfo": clientInfo,
		},
	})
	if err != nil {
		return nil, err
	}
	session := hdr.Get(sessionHeader)
	if session != "" {
		if !sessionRE.MatchString(session) {
			return nil, fmt.Errorf("%w: malformed session id", ErrUpstream)
		}
		defer u.closeSession(ctx, c, session)
	}
	res, err := rpcResult(raw)
	if err != nil {
		return nil, err
	}
	var in struct {
		ProtocolVersion string `json:"protocolVersion"`
	}
	if json.Unmarshal(res, &in) != nil || in.ProtocolVersion != VersionLegacy {
		return nil, fmt.Errorf("%w: server does not speak MCP %s", ErrUpstream, VersionLegacy)
	}
	if _, _, err := u.send(ctx, http.MethodPost, c, legacyHeader(session),
		map[string]any{"jsonrpc": "2.0", "method": "notifications/initialized"}); err != nil {
		return nil, err
	}
	params := c.Params
	if params == nil {
		params = map[string]any{}
	}
	raw, _, err = u.send(ctx, http.MethodPost, c, legacyHeader(session),
		map[string]any{"jsonrpc": "2.0", "id": rpcID, "method": c.Method, "params": params})
	if err != nil {
		return nil, err
	}
	return rpcResult(raw)
}

func legacyHeader(session string) http.Header {
	h := http.Header{}
	h.Set("MCP-Protocol-Version", VersionLegacy)
	if session != "" {
		h.Set(sessionHeader, session)
	}
	return h
}

// closeSession ends the session, which also stops whatever still runs in it. After a halt or a
// timeout it does not wait: a slow server must not delay the caller's answer. Best effort: a
// server may refuse DELETE and expire the session itself.
func (u *Upstream) closeSession(ctx context.Context, c UpstreamCall, session string) {
	end := func() {
		dctx, cancel := context.WithTimeout(context.WithoutCancel(ctx), closeTimeout)
		defer cancel()
		_, _, _ = u.send(dctx, http.MethodDelete, c, legacyHeader(session), nil)
	}
	if ctx.Err() != nil {
		go end()
		return
	}
	end()
}
