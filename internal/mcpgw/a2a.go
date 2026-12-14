package mcpgw

import (
	"bytes"
	"context"
	"crypto/ed25519"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"time"

	suryav1 "github.com/NagaRameshKB/surya/gen/go/surya/v1"
	"github.com/NagaRameshKB/surya/internal/a2agw"
	"github.com/NagaRameshKB/surya/internal/audit"
	"github.com/NagaRameshKB/surya/internal/registry/signing"
	"github.com/NagaRameshKB/surya/internal/registry/tools"
)

// metaDelegation carries the run's delegation chain (outermost first) from the orchestrator.
const metaDelegation = "dev.surya/delegation"

// Delegator calls peer agents for a2a/<peer> tools (M5): it verifies the peer's Agent Card
// against the keys pinned in the signed manifest, obtains an audience-bound token by RFC 8693
// token exchange of this workload's projected token, sends one message and waits for the
// task to finish. The peer's answer returns as untrusted tool output.
type Delegator struct {
	TokenEndpoint    string // https
	SubjectTokenFile string // projected service-account token, re-read per call
	Client           *http.Client
	PollEvery        time.Duration
}

var errDelegation = errors.New("mcpgw: delegation failed")

// client never follows redirects, whatever client it was given: the token endpoint, the
// card and the peer are the configured or signed URLs, never a place a response points to.
func (d *Delegator) client() *http.Client {
	c := http.Client{Timeout: 30 * time.Second}
	if d.Client != nil {
		c = *d.Client
	}
	c.CheckRedirect = func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse }
	return &c
}

// exchange performs the RFC 8693 token exchange for audience.
func (d *Delegator) exchange(ctx context.Context, audience string) (string, error) {
	subject, err := os.ReadFile(filepath.Clean(d.SubjectTokenFile))
	if err != nil {
		return "", fmt.Errorf("%w: subject token: %v", errDelegation, err)
	}
	form := url.Values{
		"grant_type":           {"urn:ietf:params:oauth:grant-type:token-exchange"},
		"subject_token":        {strings.TrimSpace(string(subject))},
		"subject_token_type":   {"urn:ietf:params:oauth:token-type:jwt"},
		"requested_token_type": {"urn:ietf:params:oauth:token-type:access_token"},
		"audience":             {audience},
	}
	req, err := http.NewRequestWithContext(ctx, http.MethodPost, d.TokenEndpoint, strings.NewReader(form.Encode()))
	if err != nil {
		return "", err
	}
	req.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	var out struct {
		AccessToken string `json:"access_token"`
		TokenType   string `json:"token_type"`
	}
	if err := d.doJSON(req, &out); err != nil || out.AccessToken == "" || !strings.EqualFold(out.TokenType, "bearer") {
		return "", fmt.Errorf("%w: token exchange: %v", errDelegation, err)
	}
	return out.AccessToken, nil
}

func (d *Delegator) doJSON(req *http.Request, out any) error {
	resp, err := d.client().Do(req)
	if err != nil {
		return err
	}
	defer resp.Body.Close()
	raw, err := io.ReadAll(io.LimitReader(resp.Body, 1<<20))
	if err != nil {
		return err
	}
	if resp.StatusCode != http.StatusOK {
		return fmt.Errorf("status %d", resp.StatusCode)
	}
	return json.Unmarshal(raw, out)
}

// verifyCard fetches the peer's card and checks it is signed by a pinned key and lists the
// manifest's server URL as its HTTP+JSON interface.
func (d *Delegator) verifyCard(ctx context.Context, t tools.Tool) error {
	trust := a2agw.Trust{Keys: map[string]ed25519.PublicKey{}}
	for kid, k := range t.CardKeys {
		pub, err := base64.StdEncoding.DecodeString(k)
		if err == nil && signing.CheckEd25519(pub) == nil {
			trust.Keys[kid] = pub
		}
	}
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, strings.TrimSuffix(t.ServerURL, "/")+"/.well-known/agent-card.json", nil)
	if err != nil {
		return err
	}
	var raw json.RawMessage
	if err := d.doJSON(req, &raw); err != nil {
		return fmt.Errorf("%w: card: %v", errDelegation, err)
	}
	card, err := trust.VerifyCard(raw)
	if err != nil {
		return fmt.Errorf("%w: card: %v", errDelegation, err)
	}
	ifaces, _ := card["supportedInterfaces"].([]any)
	if !slices.ContainsFunc(ifaces, func(v any) bool {
		m, _ := v.(map[string]any)
		return m["url"] == t.ServerURL && m["protocolBinding"] == "HTTP+JSON"
	}) {
		return fmt.Errorf("%w: card does not list %s", errDelegation, t.ServerURL)
	}
	return nil
}

type peerTask struct {
	ID     string `json:"id"`
	Status struct {
		State string `json:"state"`
	} `json:"status"`
	Artifacts []struct {
		Parts []struct {
			Text string `json:"text"`
		} `json:"parts"`
	} `json:"artifacts"`
}

func (t peerTask) answer() string {
	var b strings.Builder
	for _, a := range t.Artifacts {
		for _, p := range a.Parts {
			b.WriteString(p.Text)
		}
	}
	return b.String()
}

// send delivers one message and polls the task until it is terminal or ctx ends.
func (d *Delegator) send(ctx context.Context, t tools.Tool, token, text string, chain []string) (peerTask, error) {
	body, _ := json.Marshal(map[string]any{"message": map[string]any{
		"messageId": newID(), "role": "ROLE_USER", "parts": []any{map[string]any{"text": text}},
		"metadata": map[string]any{metaDelegation: chain},
	}})
	base := strings.TrimSuffix(t.ServerURL, "/")
	req, err := http.NewRequestWithContext(ctx, http.MethodPost, base+"/message:send", bytes.NewReader(body))
	if err != nil {
		return peerTask{}, err
	}
	var sent struct {
		Task peerTask `json:"task"`
	}
	for _, h := range [][2]string{{"Authorization", "Bearer " + token}, {"A2A-Version", "1.0"}, {"Content-Type", "application/json"}} {
		req.Header.Set(h[0], h[1])
	}
	if err := d.doJSON(req, &sent); err != nil || sent.Task.ID == "" {
		return peerTask{}, fmt.Errorf("%w: send: %v", errDelegation, err)
	}
	task, every := sent.Task, d.PollEvery
	if every <= 0 {
		every = time.Second
	}
	for !terminalState(task.Status.State) {
		select {
		case <-ctx.Done():
			return task, ctx.Err()
		case <-time.After(every):
		}
		req, _ := http.NewRequestWithContext(ctx, http.MethodGet, base+"/tasks/"+url.PathEscape(sent.Task.ID), nil)
		req.Header.Set("Authorization", "Bearer "+token)
		req.Header.Set("A2A-Version", "1.0")
		if err := d.doJSON(req, &task); err != nil {
			return task, fmt.Errorf("%w: poll: %v", errDelegation, err)
		}
	}
	return task, nil
}

func terminalState(s string) bool {
	switch s {
	case "TASK_STATE_COMPLETED", "TASK_STATE_FAILED", "TASK_STATE_CANCELED", "TASK_STATE_REJECTED":
		return true
	}
	return false
}

// delegate is forward for a2a tools: governed, audited first, and its output tainted.
func (g *Gateway) delegate(ctx context.Context, t tools.Tool, args json.RawMessage, digest, approvalID string, chain []string) (any, *rpcError) {
	if g.Delegation == nil {
		return nil, rpcErr(codeUnavailable, "delegation not configured", nil)
	}
	if g.Governor != nil {
		if err := g.Governor.Check(ctx, suryav1.TelemetryKind_TELEMETRY_KIND_A2A_DELEGATE, "", t.Name, digest, chain); err != nil {
			return nil, rpcErr(codeThrottled, "throttled by the platform governor", nil)
		}
	}
	callID := newID()
	if err := g.Audit.Record(ctx, audit.Event{Type: "a2a.delegate", Payload: map[string]any{
		"call_id": callID, "peer": t.Name, "server_url": t.ServerURL, "args_sha256": digest,
		"approval_id": approvalID, "chain": chain,
	}}); err != nil {
		return nil, rpcErr(codeUnavailable, "audit unavailable", nil)
	}
	cctx, cancel := context.WithTimeout(ctx, g.callTimeout())
	defer cancel()
	var msg struct {
		Message string `json:"message"`
	}
	text := string(args)
	if json.Unmarshal(args, &msg) == nil && msg.Message != "" {
		text = msg.Message
	}
	var pt peerTask
	err := g.Delegation.verifyCard(cctx, t)
	if err == nil {
		var tok string
		if tok, err = g.Delegation.exchange(cctx, t.Audience); err == nil {
			pt, err = g.Delegation.send(cctx, t, tok, text, chain)
		}
	}
	if err != nil {
		g.result(ctx, callID, t.Name, digest, nil, err.Error())
		return nil, rpcErr(codeUpstream, "peer agent failed", nil)
	}
	raw, _ := json.Marshal(pt)
	g.result(ctx, callID, t.Name, digest, raw, "")
	content, _ := json.Marshal([]any{map[string]any{"type": "text", "text": pt.answer()}})
	return map[string]any{
		"resultType": "complete", "content": json.RawMessage(content), "isError": pt.Status.State != "TASK_STATE_COMPLETED",
		"_meta": map[string]any{metaTrust: "tool_output", "dev.surya/callId": callID, "dev.surya/peerState": pt.Status.State},
	}, nil
}
