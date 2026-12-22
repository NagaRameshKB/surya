package mcpgw

import (
	"bytes"
	"context"
	"crypto/rand"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"strings"
	"time"

	"github.com/santhosh-tekuri/jsonschema/v6"

	suryav1 "github.com/NagaRameshKB/surya/gen/go/surya/v1"
	"github.com/NagaRameshKB/surya/internal/audit"
	"github.com/NagaRameshKB/surya/internal/authz"
	"github.com/NagaRameshKB/surya/internal/killswitch"
	"github.com/NagaRameshKB/surya/internal/registry/signing"
	"github.com/NagaRameshKB/surya/internal/registry/tools"
	"github.com/NagaRameshKB/surya/internal/secrets"
	"github.com/NagaRameshKB/surya/internal/tenancy"
)

// call runs the enforced tools/call path of M3-design §2.
func (g *Gateway) call(ctx context.Context, server string, p params) (any, *rpcError) {
	pr, err := tenancy.From(ctx)
	if err != nil {
		return nil, rpcErr(codeForbidden, "not permitted", nil)
	}
	t, err := g.Registry.Lookup(ctx, server+"/"+p.Name)
	switch {
	case errors.Is(err, tools.ErrNotFound):
		return nil, rpcErr(codeInvalidParams, "unknown tool", nil)
	case errors.Is(err, tools.ErrQuarantined):
		return nil, rpcErr(codeForbidden, "tool is quarantined", nil)
	case err != nil:
		g.log().Error("registry lookup failed", "tool", p.Name, "err", err.Error())
		return nil, rpcErr(codeUnavailable, "registry unavailable", nil)
	}
	args := p.Arguments
	if len(args) == 0 {
		args = json.RawMessage(`{}`)
	}
	canon, err := validateArgs(t.InputSchema, args)
	if err != nil {
		return nil, rpcErr(codeInvalidParams, "arguments do not match the tool schema", nil)
	}
	headers, err := paramHeaders(t.InputSchema, canon)
	if err != nil {
		return nil, rpcErr(codeInvalidParams, "an argument cannot be sent as the header this tool asks for", nil)
	}
	digest := signing.Digest(canon)
	requester, runID := pr.Subject, ""
	if pr.HasRole("agent_runtime") && p.metaString(metaOnBehalfOf) != "" {
		requester = p.metaString(metaOnBehalfOf) // the human who started the run
		runID = p.metaString(metaRunID)
	} else if id := p.metaString(metaRunID); id != "" { // a client run: must be the caller's own
		if e := g.clientRun(ctx, id); e != nil {
			return nil, e
		}
		runID = id
	}
	force := pr.HasRole("agent_runtime") && p.metaString(metaForceHITL) == "true"
	ctx = tenancy.WithRun(ctx, runID)
	if g.Halt != nil {
		if err := g.Halt.Halted(ctx); err != nil {
			return nil, halted(err)
		}
		var stop context.CancelFunc
		ctx, stop = g.Halt.BindRun(ctx) // a halt cancels the upstream call at once
		defer stop()
	}
	if g.Governor != nil {
		if err := g.Governor.Check(ctx, suryav1.TelemetryKind_TELEMETRY_KIND_TOOL_CALL, pr.Subject, t.Name, digest, nil); err != nil {
			return nil, rpcErr(codeThrottled, "throttled by the platform governor", nil)
		}
	}
	gated := t.Gated() || force
	approvalID := p.metaString(metaApproval)
	action := "tool.call.read"
	if t.AccessMode != "read" {
		action = "tool.call.write"
	}
	d, err := g.Authz.Decide(ctx, action, authz.Resource{
		TenantID: pr.TenantID, EnvironmentID: pr.EnvironmentID,
		EnvKind: pr.EnvKind, Destructive: t.Destructive, RequiresHITL: t.RequiresHITL,
		HITLApproved: gated,
	}) // a gated call is forwarded only after an approval is consumed below
	if err != nil {
		return nil, rpcErr(codeUnavailable, "policy unavailable", nil)
	}
	if !d.Allow {
		return nil, rpcErr(codeForbidden, "not permitted", nil)
	}
	if gated {
		if e := g.gate(ctx, t, digest, canon, requester, approvalID, runID); e != nil {
			return nil, e
		}
	}
	if t.Protocol == "a2a" {
		return g.delegate(ctx, t, canon, digest, approvalID, delegationChain(pr, p))
	}
	return g.forward(ctx, t, canon, headers, digest, approvalID)
}

// halted is the -32014 answer. Its scope tells a client whether this run is over ("run") or
// the platform is paused ("platform"); either way the client must not retry the run (G5).
func halted(err error) *rpcError {
	return rpcErr(codeHalted, "halted by the kill switch", map[string]any{"scope": killswitch.Scope(err)})
}

// delegationChain is the run's chain plus the calling agent; only agent runs have one.
func delegationChain(pr tenancy.Principal, p params) []string {
	agent, ok := strings.CutPrefix(pr.Subject, "agent:")
	if !pr.HasRole("agent_runtime") || !ok {
		return []string{}
	}
	var chain []string
	if c := p.metaString(metaDelegation); c != "" {
		chain = strings.Split(c, ",")
	}
	return append(chain, agent)
}

// maxReviewArgs is the largest argument object a reviewer is shown (hitl.MaxPreview). A gated
// call with larger arguments is refused: nobody can approve what they cannot see.
const maxReviewArgs = 8192

// gate consumes a matching approval or opens a new one (invariant 5).
func (g *Gateway) gate(ctx context.Context, t tools.Tool, digest string, canon []byte, requester, approvalID, runID string) *rpcError {
	if approvalID != "" {
		if err := g.Approvals.Consume(ctx, approvalID, t.Name, digest, requester); err == nil {
			return nil
		}
	}
	if len(canon) > maxReviewArgs {
		return rpcErr(codeInvalidParams, "arguments too large for human review", nil)
	}
	id, err := g.Approvals.Request(ctx, t.Server, t.Name, digest, requester, runID, canon)
	if err != nil {
		g.log().Error("approval request failed", "tool", t.Name, "err", err.Error())
		return rpcErr(codeUnavailable, "approval store unavailable", nil)
	}
	return rpcErr(codeApproval, "approval required", map[string]any{"approvalId": id, "argsSha256": digest})
}

// forward audits, leases a credential and calls the upstream server named by the registry.
func (g *Gateway) forward(ctx context.Context, t tools.Tool, args json.RawMessage, headers map[string]string,
	digest, approvalID string,
) (any, *rpcError) {
	if _, ok := g.Backends[t.Server]; !ok {
		g.log().Error("tool call refused", "tool", t.Name, "err", errNoBackend.Error())
		return nil, rpcErr(codeUnavailable, "server not configured", nil)
	}
	callID := newID()
	// Invariant 7: nothing is sent upstream unless this append succeeds.
	if err := g.Audit.Record(ctx, audit.Event{Type: "tool.call", Payload: map[string]any{
		"call_id": callID, "tool": t.Name, "server_url": t.ServerURL, "args_sha256": digest,
		"access_mode": t.AccessMode, "destructive": t.Destructive, "approval_id": approvalID,
	}}); err != nil {
		return nil, rpcErr(codeUnavailable, "audit unavailable", nil)
	}
	task := tenancy.RunFrom(ctx) // run-scoped leases are revocable by the kill switch (M4)
	if task == "" {
		task = callID
	}
	bearer, release, err := g.credential(ctx, t.Server, task, t.Name, t.ServerURL)
	if err != nil {
		g.result(ctx, callID, t.Name, digest, nil, "lease failed")
		return nil, rpcErr(codeUnavailable, "credential unavailable", nil)
	}
	defer release()
	cctx, cancel := context.WithTimeout(ctx, g.callTimeout())
	defer cancel()
	raw, err := g.Upstream.Do(cctx, UpstreamCall{
		URL: t.ServerURL, Bearer: bearer, Method: "tools/call", Name: shortName(t.Name), Headers: headers,
		Protocol: g.Protocols[t.Server],
		Params:   map[string]any{"name": shortName(t.Name), "arguments": args},
	})
	if err != nil {
		g.result(ctx, callID, t.Name, digest, nil, err.Error())
		if g.Halt != nil {
			if herr := g.Halt.Halted(ctx); herr != nil {
				return nil, halted(herr)
			}
		}
		return nil, rpcErr(codeUpstream, "upstream tool server failed", nil)
	}
	var res struct {
		Content           json.RawMessage `json:"content"`
		StructuredContent json.RawMessage `json:"structuredContent,omitempty"`
		IsError           bool            `json:"isError,omitempty"`
		ResultType        string          `json:"resultType"`
	}
	if err := json.Unmarshal(raw, &res); err != nil || len(res.Content) == 0 ||
		(res.ResultType != "" && res.ResultType != "complete") {
		g.result(ctx, callID, t.Name, digest, raw, "malformed or input_required result")
		return nil, rpcErr(codeUpstream, "upstream tool server returned an unsupported result", nil)
	}
	g.result(ctx, callID, t.Name, digest, raw, "")
	out := map[string]any{
		"resultType": "complete", "content": res.Content, "isError": res.IsError,
		"_meta": map[string]any{metaTrust: "tool_output", "dev.surya/callId": callID},
	}
	if len(res.StructuredContent) > 0 {
		out["structuredContent"] = res.StructuredContent
	}
	return out, nil
}

// result audits the outcome (best effort: the governed action already happened).
func (g *Gateway) result(ctx context.Context, callID, tool, digest string, raw []byte, failure string) {
	ev := audit.Event{Type: "tool.result", Payload: map[string]any{
		"call_id": callID, "tool": tool, "args_sha256": digest, "result_sha256": signing.Digest(raw),
		"bytes": len(raw), "error": failure,
	}}
	if err := g.Audit.Record(context.WithoutCancel(ctx), ev); err != nil {
		g.log().Error("tool.result audit failed", "call_id", callID, "err", err.Error())
	}
}

// credential leases a task-scoped credential for server (60–300 s) and returns a release
// func that revokes it. Servers configured with NoCredential get an empty bearer.
func (g *Gateway) credential(ctx context.Context, server, taskID, tool, target string) (string, func(), error) {
	backend, ok := g.Backends[server]
	switch {
	case !ok:
		return "", nil, errNoBackend
	case backend == NoCredential:
		return "", func() {}, nil
	}
	lease, err := g.Leases.Issue(ctx, secrets.Request{
		Backend: backend, TaskID: taskID, Tool: tool,
		Target: target, TTL: g.leaseTTL(),
	})
	if err != nil {
		return "", nil, err
	}
	return lease.Credential.Secret, func() { _ = g.Leases.Revoke(context.WithoutCancel(ctx), lease.ID) }, nil
}

func (g *Gateway) leaseTTL() time.Duration {
	if g.LeaseTTL > 0 {
		return g.LeaseTTL
	}
	return 60 * time.Second
}

func (g *Gateway) callTimeout() time.Duration {
	if g.CallTimeout > 0 {
		return g.CallTimeout
	}
	return 30 * time.Second
}

// validateArgs checks arguments against the signed input schema and returns their
// canonical encoding (the bytes that are hashed, approved and forwarded).
func validateArgs(schema, args json.RawMessage) (json.RawMessage, error) {
	doc, err := jsonschema.UnmarshalJSON(bytes.NewReader(args))
	if err != nil {
		return nil, err
	}
	if _, ok := doc.(map[string]any); !ok {
		return nil, fmt.Errorf("arguments must be an object")
	}
	sdoc, err := jsonschema.UnmarshalJSON(bytes.NewReader(schema))
	if err != nil {
		return nil, err
	}
	c := jsonschema.NewCompiler()
	c.DefaultDraft(jsonschema.Draft2020)
	if err := c.AddResource("input.json", sdoc); err != nil {
		return nil, err
	}
	s, err := c.Compile("input.json")
	if err != nil {
		return nil, err
	}
	if err := s.Validate(doc); err != nil {
		return nil, err
	}
	// Canonicalise the validated document itself (numbers kept as their literals), so the
	// bytes approved and forwarded are exactly what the schema saw: no float64 rounding.
	canon, err := audit.Canonical(doc)
	return json.RawMessage(canon), err
}

func newID() string {
	b := make([]byte, 16)
	_, _ = rand.Read(b)
	return hex.EncodeToString(b)
}
