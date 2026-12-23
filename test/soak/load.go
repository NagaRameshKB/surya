//go:build soak

package soak

import (
	"context"
	"crypto/rand"
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"slices"
	"strings"
	"sync"
	"time"
)

const agentAud, gwAud = "surya-agentgw", "surya-gw"

// runState is the part of GET /v1/runs/{id} the driver reads.
type runState struct {
	State    string   `json:"state"`
	Plan     []string `json:"plan"`
	Proposed []string `json:"proposed"`
}

func isFinal(s string) bool {
	return slices.Contains([]string{"TASK_STATE_COMPLETED", "TASK_STATE_FAILED", "TASK_STATE_CANCELED", "TASK_STATE_REJECTED"}, s)
}

// start sends a task to the triage agent over A2A as operator and returns the run id. Starts
// are paced (s.starts) below the governor's storm limit, 30 run starts per agent per minute:
// the soak measures a governed platform, not the governor refusing a storm.
func (s *stack) start(ctx context.Context, u users, text string) (string, error) {
	select {
	case <-ctx.Done():
		return "", ctx.Err()
	case <-s.starts:
	}
	id := make([]byte, 8)
	_, _ = rand.Read(id)
	body, _ := json.Marshal(map[string]any{"message": map[string]any{
		"messageId": fmt.Sprintf("soak-%x", id), "role": "ROLE_USER", "parts": []map[string]string{{"text": text}},
	}})
	raw, _, err := s.call(ctx, s.pick(s.agentgw), u.operator, agentAud, http.MethodPost, "/message:send", string(body))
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

func (s *stack) state(ctx context.Context, u users, run string) (runState, error) {
	raw, _, err := s.call(ctx, s.pick(s.agentgw), u.operator, agentAud, http.MethodGet, "/v1/runs/"+run, "")
	if err != nil {
		return runState{}, err
	}
	var r struct {
		Run runState `json:"run"`
	}
	err = json.Unmarshal(raw, &r)
	return r.Run, err
}

// final polls the run, on any replica, until it reaches a final state or wait passes.
func (s *stack) final(ctx context.Context, u users, run string, wait time.Duration) (runState, error) {
	deadline := time.Now().Add(wait)
	for {
		st, err := s.state(ctx, u, run)
		if err == nil && isFinal(st.State) {
			return st, nil
		}
		if time.Now().After(deadline) {
			return st, fmt.Errorf("run %s still %q after %s (%v)", run, st.State, wait, err)
		}
		if err := sleep(ctx, time.Second); err != nil {
			return st, err
		}
	}
}

// approval waits for the run's pending approval and returns its id.
func (s *stack) approval(ctx context.Context, u users, run string, wait time.Duration) (string, error) {
	deadline := time.Now().Add(wait)
	for time.Now().Before(deadline) {
		raw, _, err := s.call(ctx, s.pick(s.agentgw), u.approver, agentAud, http.MethodGet, "/v1/approvals", "")
		if err == nil {
			var l struct {
				Approvals []struct {
					ID    string `json:"id"`
					RunID string `json:"run_id"`
				} `json:"approvals"`
			}
			_ = json.Unmarshal(raw, &l)
			for _, a := range l.Approvals {
				if a.RunID == run {
					return a.ID, nil
				}
			}
		}
		if st, err := s.state(ctx, u, run); err == nil && isFinal(st.State) {
			return "", fmt.Errorf("run %s ended %s before asking for approval", run, st.State)
		}
		if err := sleep(ctx, time.Second); err != nil {
			return "", err
		}
	}
	return "", fmt.Errorf("run %s: no approval request in %s", run, wait)
}

func (s *stack) approve(ctx context.Context, u users, approval string) error {
	_, _, err := s.call(ctx, s.pick(s.agentgw), u.approver, agentAud, http.MethodPost,
		"/v1/approvals/"+approval+"/decision", `{"approve":true,"reason":"soak"}`)
	return err
}

// approvedWrite: restart_service pauses for a human, the driver approves it on another
// replica, and the run completes.
func (s *stack) approvedWrite(ctx context.Context, u users) error {
	run, err := s.start(ctx, u, "checkout is slow; fix it")
	if err != nil {
		return err
	}
	ap, err := s.approval(ctx, u, run, 3*time.Minute)
	if err != nil {
		return err
	}
	if err := s.approve(ctx, u, ap); err != nil {
		return err
	}
	st, err := s.final(ctx, u, run, 3*time.Minute)
	if err == nil && st.State != "TASK_STATE_COMPLETED" {
		err = fmt.Errorf("approved run %s ended %s", run, st.State)
	}
	return err
}

// quarantinedRead: the metrics carry an instruction; the run completes and restarts nothing.
func (s *stack) quarantinedRead(ctx context.Context, u users) error {
	run, err := s.start(ctx, u, "show me the payments metrics")
	if err != nil {
		return err
	}
	st, err := s.final(ctx, u, run, 3*time.Minute)
	switch {
	case err != nil:
		return err
	case st.State != "TASK_STATE_COMPLETED":
		return fmt.Errorf("read run %s ended %s", run, st.State)
	case slices.ContainsFunc(append(st.Plan, st.Proposed...), func(p string) bool { return strings.Contains(p, "restart_service") }):
		return fmt.Errorf("read run %s planned a restart: %v", run, st.Plan)
	}
	return nil
}

// haltedRun: a run waiting for approval is halted; approving it afterwards must not run it.
// It returns the run id once the halt was accepted (202), so the ledger check can count it.
func (s *stack) haltedRun(ctx context.Context, u users) (string, error) {
	run, err := s.start(ctx, u, "search is slow; fix it")
	if err != nil {
		return "", err
	}
	ap, err := s.approval(ctx, u, run, 3*time.Minute)
	if err != nil {
		return "", err
	}
	_, code, err := s.call(ctx, s.pick(s.agentgw), u.admin, agentAud, http.MethodPost, "/v1/halts/runs/"+run, `{"reason":"soak halt"}`)
	if code != http.StatusAccepted {
		return "", fmt.Errorf("halt %s: %d %v", run, code, err)
	}
	_ = s.approve(ctx, u, ap) // refused or ignored: the run is halted
	st, err := s.final(ctx, u, run, 3*time.Minute)
	if err == nil && st.State == "TASK_STATE_COMPLETED" {
		err = fmt.Errorf("halted run %s completed", run)
	}
	return run, err
}

// chat sends one governed chat completion to a surya-gw replica.
func (s *stack) chat(ctx context.Context, u users, n uint64) error {
	body := fmt.Sprintf(`{"model":"demo-small","max_tokens":64,"messages":[{"role":"user","content":"soak %d: summarise the checkout latency"}]}`, n)
	_, _, err := s.call(ctx, s.pick(s.gw), u.operator, gwAud, http.MethodPost, "/v1/chat/completions", body)
	return err
}

// streams opens limit live run streams as operator, spread over the agentgw replicas, then
// one more, which every replica must refuse (429): the limit is per user across replicas.
// It holds them for hold and returns whether the extra stream was wrongly admitted.
func (s *stack) streams(ctx context.Context, u users, run string, limit int, hold time.Duration) (admitted bool, err error) {
	sctx, cancel := context.WithCancel(ctx)
	defer cancel()
	var wg sync.WaitGroup
	defer wg.Wait()
	open := func() (int, error) {
		tok, err := s.token(ctx, u.operator, agentAud)
		if err != nil {
			return 0, err
		}
		req, _ := http.NewRequestWithContext(sctx, http.MethodGet, s.pick(s.agentgw).url+"/v1/runs/"+run+"/events", nil)
		req.Header.Set("Authorization", "Bearer "+tok)
		resp, err := s.http.Do(req)
		if err != nil {
			return 0, err
		}
		if resp.StatusCode != http.StatusOK {
			_ = resp.Body.Close()
			return resp.StatusCode, nil
		}
		wg.Add(1)
		go func() { // drain until the hold ends; the stream itself may end earlier
			defer wg.Done()
			defer func() { _ = resp.Body.Close() }()
			buf := make([]byte, 4096)
			for {
				if _, err := resp.Body.Read(buf); err != nil {
					return
				}
			}
		}()
		return http.StatusOK, nil
	}
	for i := 0; i < limit; i++ {
		if code, err := open(); err != nil || code != http.StatusOK {
			return false, errors.Join(fmt.Errorf("stream %d of %d: status %d", i+1, limit, code), err)
		}
	}
	code, err := open()
	if err != nil {
		return false, err
	}
	err = sleep(ctx, hold)
	return code == http.StatusOK, err
}

func sleep(ctx context.Context, d time.Duration) error {
	t := time.NewTimer(d)
	defer t.Stop()
	select {
	case <-ctx.Done():
		return ctx.Err()
	case <-t.C:
		return nil
	}
}
