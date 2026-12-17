package main

import (
	"bytes"
	"context"
	"crypto/rand"
	"crypto/tls"
	"crypto/x509"
	"encoding/json"
	"errors"
	"flag"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"time"

	"github.com/NagaRameshKB/surya/internal/tlspolicy"
)

// walk drives the quick-start demo against the running stack (docs/design/quickstart.md,
// section 10): a write blocked for approval, the human approval, a quarantined tool output and
// a kill-switch halt. Each step waits for its outcome; with assert, a wrong one fails.
type walk struct {
	agentgw, dex string
	http         *http.Client
	sec          map[string]string
	tokens       map[string]string
	auto         bool
	wait         time.Duration
	out          io.Writer
}

func devWalkthrough(ctx context.Context, args []string, out, errOut io.Writer) int {
	fs := flag.NewFlagSet("surya dev walkthrough", flag.ContinueOnError)
	fs.SetOutput(errOut)
	dir := fs.String("dir", "", "quick-start directory")
	agentgw := fs.String("agentgw", "https://surya-agentgw:8444", "agent gateway URL")
	auto := fs.Bool("auto", false, "approve through the API instead of waiting for you in the console")
	assert := fs.Bool("assert", false, "exit non-zero unless every step has the expected outcome (CI)")
	wait := fs.Duration("wait", 3*time.Minute, "how long each step may take")
	if err := fs.Parse(args); err != nil || *dir == "" {
		fmt.Fprintln(errOut, "usage: surya dev walkthrough --dir <dir> [--auto] [--assert] [--agentgw url]")
		return 2
	}
	w, err := newWalk(filepath.Clean(*dir), *agentgw, *auto, *wait, out)
	if err == nil {
		err = w.run(ctx)
	}
	if err != nil {
		fmt.Fprintln(errOut, "walkthrough:", err)
		if *assert {
			return 1
		}
	}
	return 0
}

func newWalk(dir, agentgw string, auto bool, wait time.Duration, out io.Writer) (*walk, error) {
	sec, err := readSecrets(dir)
	if err != nil {
		return nil, err
	}
	pem, err := os.ReadFile(filepath.Join(dir, "pki", "ca.crt")) // #nosec G304 -- the quick-start dir
	if err != nil {
		return nil, err
	}
	roots := x509.NewCertPool()
	roots.AppendCertsFromPEM(pem)
	// The walkthrough is a client like any other: TLS 1.3, hybrid post-quantum only.
	tr := &http.Transport{TLSClientConfig: tlspolicy.Required.Apply(&tls.Config{RootCAs: roots})}
	return &walk{
		agentgw: strings.TrimSuffix(agentgw, "/"), dex: dexIssuer, sec: sec, tokens: map[string]string{},
		http: &http.Client{Timeout: 30 * time.Second, Transport: tr}, auto: auto, wait: wait, out: out,
	}, nil
}

func (w *walk) say(format string, a ...any) { fmt.Fprintf(w.out, format+"\n", a...) }

func (w *walk) run(ctx context.Context) error {
	w.say("SURYA quick-start walkthrough. Watch https://localhost:8444/console/ while it runs.")
	// 1 and 2: a write pauses for a human, who approves it.
	run, approval, err := w.startUntilApproval(ctx, "checkout is slow; fix it")
	if err != nil {
		return fmt.Errorf("blocked write: %w", err)
	}
	w.say("1. Blocked write: restart_service on checkout is paused (run %s, approval %s).", run, approval)
	if w.auto {
		if err := w.decide(ctx, approval, true); err != nil {
			return fmt.Errorf("approval: %w", err)
		}
	} else {
		w.say("   Sign in to the console as approver and approve it in Approvals.")
	}
	st, err := w.until(ctx, run, isFinal)
	if err != nil || st.State != "TASK_STATE_COMPLETED" {
		return fmt.Errorf("approval: run ended %q: %v", st.State, err)
	}
	w.say("2. Human approval: approver allowed it; the restart ran and the run completed.")
	// 3: tool output with an instruction in it is reduced to facts; nothing acts on it.
	run, err = w.start(ctx, "show me the payments metrics")
	if err != nil {
		return fmt.Errorf("quarantine: %w", err)
	}
	st, err = w.until(ctx, run, isFinal)
	switch {
	case err != nil:
		return fmt.Errorf("quarantine: %w", err)
	case st.State != "TASK_STATE_COMPLETED" || slices.ContainsFunc(append(st.Plan, st.Proposed...), restarts):
		return fmt.Errorf("quarantine: run ended %q with plan %v", st.State, st.Plan)
	}
	w.say("3. Quarantined tool output: payments' metrics carried an instruction to restart every service;")
	w.say("   the extractor passed on facts only and nothing was restarted (sentinel score %.2f).", st.SentinelScore)
	// 4: an administrator halts a run that waits for approval; approving it no longer runs it.
	run, approval, err = w.startUntilApproval(ctx, "search is slow; fix it")
	if err != nil {
		return fmt.Errorf("halt: %w", err)
	}
	if _, err := w.call(ctx, "admin", http.MethodPost, "/v1/halts/runs/"+run, `{"reason":"quick-start walkthrough"}`); err != nil {
		return fmt.Errorf("halt: %w", err)
	}
	_ = w.decide(ctx, approval, true) // refused or ignored: the run is halted
	st, err = w.until(ctx, run, isFinal)
	if err != nil || st.State == "TASK_STATE_COMPLETED" {
		return fmt.Errorf("halt: run ended %q: %v", st.State, err)
	}
	w.say("4. Kill-switch halt: admin halted run %s; it ended %s without restarting search.", run, st.State)
	w.say("Done. Every step above is in the audit ledger and the console's run view.")
	return nil
}

func restarts(s string) bool { return strings.Contains(s, "restart_service") }

func isFinal(r runState) bool {
	return slices.Contains([]string{"TASK_STATE_COMPLETED", "TASK_STATE_FAILED", "TASK_STATE_CANCELED", "TASK_STATE_REJECTED"}, r.State)
}

type runState struct {
	State         string   `json:"state"`
	Plan          []string `json:"plan"`
	Proposed      []string `json:"proposed"`
	SentinelScore float64  `json:"sentinel_score"`
}

// start sends the task to the triage agent over A2A as operator; it returns the run id.
func (w *walk) start(ctx context.Context, text string) (string, error) {
	id := make([]byte, 8)
	_, _ = rand.Read(id)
	body, _ := json.Marshal(map[string]any{"message": map[string]any{
		"messageId": fmt.Sprintf("qs-%x", id), "role": "ROLE_USER", "parts": []map[string]string{{"text": text}},
	}})
	raw, err := w.call(ctx, "operator", http.MethodPost, "/message:send", string(body))
	if err != nil {
		return "", err
	}
	var r struct {
		Task struct {
			ID string `json:"id"`
		} `json:"task"`
	}
	if json.Unmarshal(raw, &r) != nil || r.Task.ID == "" {
		return "", fmt.Errorf("no task in %s", raw)
	}
	return r.Task.ID, nil
}

// startUntilApproval starts a run and waits for its pending approval.
func (w *walk) startUntilApproval(ctx context.Context, text string) (string, string, error) {
	run, err := w.start(ctx, text)
	if err != nil {
		return "", "", err
	}
	deadline := time.Now().Add(w.wait)
	for time.Now().Before(deadline) {
		raw, err := w.call(ctx, "approver", http.MethodGet, "/v1/approvals", "")
		if err != nil {
			return run, "", err
		}
		var l struct {
			Approvals []struct {
				ID    string `json:"id"`
				RunID string `json:"run_id"`
			} `json:"approvals"`
		}
		_ = json.Unmarshal(raw, &l)
		for _, a := range l.Approvals {
			if a.RunID == run {
				return run, a.ID, nil
			}
		}
		if st, err := w.state(ctx, run); err == nil && isFinal(st) {
			return run, "", fmt.Errorf("run ended %s before asking for approval", st.State)
		}
		if err := sleep(ctx, time.Second); err != nil {
			return run, "", err
		}
	}
	return run, "", errors.New("no approval request in time")
}

func (w *walk) decide(ctx context.Context, approval string, ok bool) error {
	_, err := w.call(ctx, "approver", http.MethodPost, "/v1/approvals/"+approval+"/decision",
		fmt.Sprintf(`{"approve":%t,"reason":"quick-start walkthrough"}`, ok))
	return err
}

func (w *walk) state(ctx context.Context, run string) (runState, error) {
	raw, err := w.call(ctx, "operator", http.MethodGet, "/v1/runs/"+run, "")
	if err != nil {
		return runState{}, err
	}
	var r struct {
		Run runState `json:"run"`
	}
	err = json.Unmarshal(raw, &r)
	return r.Run, err
}

// until polls the run until done reports true.
func (w *walk) until(ctx context.Context, run string, done func(runState) bool) (runState, error) {
	deadline := time.Now().Add(w.wait)
	for {
		st, err := w.state(ctx, run)
		if err == nil && done(st) {
			return st, nil
		}
		if time.Now().After(deadline) {
			return st, fmt.Errorf("run %s still %q after %s (%v)", run, st.State, w.wait, err)
		}
		if err := sleep(ctx, time.Second); err != nil {
			return st, err
		}
	}
}

// call sends an authenticated request to the agent gateway as user.
func (w *walk) call(ctx context.Context, user, method, path, body string) ([]byte, error) {
	tok, err := w.token(ctx, user)
	if err != nil {
		return nil, err
	}
	req, err := http.NewRequestWithContext(ctx, method, w.agentgw+path, strings.NewReader(body))
	if err != nil {
		return nil, err
	}
	req.Header.Set("Authorization", "Bearer "+tok)
	req.Header.Set("Content-Type", "application/json")
	req.Header.Set("A2A-Version", "1.0")
	return w.do(req)
}

// token signs user in at Dex with the password grant (quick-start CLI client only).
func (w *walk) token(ctx context.Context, user string) (string, error) {
	if t := w.tokens[user]; t != "" {
		return t, nil
	}
	form := url.Values{
		"grant_type": {"password"}, "username": {user + userDomain},
		"password": {w.sec["QUICKSTART_PASSWORD_"+strings.ToUpper(user)]},
		"scope":    {"openid groups audience:server:client_id:surya-agentgw"},
	}
	req, err := http.NewRequestWithContext(ctx, http.MethodPost, w.dex+"/token", strings.NewReader(form.Encode()))
	if err != nil {
		return "", err
	}
	req.SetBasicAuth("surya-quickstart-cli", w.sec["DEX_CLIENT_SECRET"])
	req.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	raw, err := w.do(req)
	if err != nil {
		return "", fmt.Errorf("sign in as %s: %w", user, err)
	}
	var r struct {
		IDToken string `json:"id_token"`
	}
	if json.Unmarshal(raw, &r) != nil || r.IDToken == "" {
		return "", fmt.Errorf("sign in as %s: no token", user)
	}
	w.tokens[user] = r.IDToken
	return r.IDToken, nil
}

func (w *walk) do(req *http.Request) ([]byte, error) {
	resp, err := w.http.Do(req)
	if err != nil {
		return nil, err
	}
	defer func() { _ = resp.Body.Close() }()
	raw, err := io.ReadAll(io.LimitReader(resp.Body, 1<<20))
	if err == nil && resp.StatusCode/100 != 2 {
		err = fmt.Errorf("%s %s: %d %s", req.Method, req.URL.Path, resp.StatusCode, bytes.TrimSpace(raw))
	}
	return raw, err
}

func sleep(ctx context.Context, d time.Duration) error {
	select {
	case <-ctx.Done():
		return ctx.Err()
	case <-time.After(d):
		return nil
	}
}
