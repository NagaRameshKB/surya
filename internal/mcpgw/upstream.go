package mcpgw

import (
	"bufio"
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"maps"
	"mime"
	"net/http"
	"strings"
)

// Upstream is the MCP client used towards tool servers. Redirects are refused (the target
// is pinned by the signed manifest) and responses are size-capped.
type Upstream struct {
	Client   *http.Client
	MaxBytes int64 // response cap; default 1 MiB
}

// Errors.
var (
	ErrTooLarge = errors.New("mcpgw: upstream response exceeds the size cap")
	ErrUpstream = errors.New("mcpgw: upstream error")
)

// NewUpstream returns a client that never follows redirects.
func NewUpstream(base *http.Client) *Upstream {
	c := *base
	c.CheckRedirect = func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse }
	return &Upstream{Client: &c}
}

func (u *Upstream) limit() int64 {
	if u.MaxBytes > 0 {
		return u.MaxBytes
	}
	return 1 << 20
}

// UpstreamCall is one MCP request to a tool server.
type UpstreamCall struct {
	URL     string
	Bearer  string // "" sends no credential
	Method  string
	Name    string // Mcp-Name, for tools/call
	Params  map[string]any
	Headers map[string]string // encoded Mcp-Param-* headers
}

// Do sends one MCP request and returns its result object.
func (u *Upstream) Do(ctx context.Context, c UpstreamCall) (json.RawMessage, error) {
	p := map[string]any{}
	maps.Copy(p, c.Params)
	p["_meta"] = map[string]any{
		metaVersion: Version, metaCapabilities: map[string]any{},
		"io.modelcontextprotocol/clientInfo": map[string]string{"name": "surya-mcpgw", "version": "m3"},
	}
	body, err := json.Marshal(map[string]any{"jsonrpc": "2.0", "id": 1, "method": c.Method, "params": p})
	if err != nil {
		return nil, err
	}
	req, err := http.NewRequestWithContext(ctx, http.MethodPost, c.URL, bytes.NewReader(body))
	if err != nil {
		return nil, err
	}
	h := req.Header
	h.Set("Content-Type", "application/json")
	h.Set("Accept", "application/json, text/event-stream")
	h.Set("MCP-Protocol-Version", Version)
	h.Set("Mcp-Method", c.Method)
	if c.Name != "" { // manifest names are plain ASCII, so no encoding is needed
		h.Set("Mcp-Name", c.Name)
	}
	for k, v := range c.Headers {
		h.Set(k, v)
	}
	if c.Bearer != "" {
		h.Set("Authorization", "Bearer "+c.Bearer)
	}
	resp, err := u.Client.Do(req)
	if err != nil {
		return nil, fmt.Errorf("%w: transport", ErrUpstream)
	}
	defer func() { _ = resp.Body.Close() }()
	raw, err := io.ReadAll(io.LimitReader(resp.Body, u.limit()+1))
	if err != nil {
		return nil, fmt.Errorf("%w: read", ErrUpstream)
	}
	if int64(len(raw)) > u.limit() {
		return nil, ErrTooLarge
	}
	if resp.StatusCode != http.StatusOK {
		return nil, fmt.Errorf("%w: http %d", ErrUpstream, resp.StatusCode)
	}
	if ct, _, _ := mime.ParseMediaType(resp.Header.Get("Content-Type")); ct == "text/event-stream" {
		raw = lastSSEResponse(raw)
	}
	var r struct {
		Result json.RawMessage `json:"result"`
		Error  *rpcError       `json:"error"`
	}
	if err := json.Unmarshal(raw, &r); err != nil {
		return nil, fmt.Errorf("%w: malformed response", ErrUpstream)
	}
	if r.Error != nil || len(r.Result) == 0 {
		return nil, fmt.Errorf("%w: json-rpc error", ErrUpstream)
	}
	return r.Result, nil
}

// lastSSEResponse returns the data of the last SSE event that carries a JSON-RPC response
// (notifications before it are ignored).
func lastSSEResponse(stream []byte) []byte {
	var last, data []byte
	flush := func() {
		if len(data) > 0 && bytes.Contains(data, []byte(`"id"`)) {
			last = data
		}
		data = nil
	}
	sc := bufio.NewScanner(bytes.NewReader(stream))
	sc.Buffer(make([]byte, 64*1024), len(stream)+1)
	for sc.Scan() {
		line := sc.Text()
		switch {
		case line == "":
			flush()
		case strings.HasPrefix(line, "data:"):
			data = append(data, strings.TrimPrefix(strings.TrimPrefix(line, "data:"), " ")...)
		}
	}
	flush()
	return last
}
