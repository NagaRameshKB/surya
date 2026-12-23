//go:build soak

package soak

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"strings"
	"time"
)

// refused reports whether a cross-tenant request was turned away (403 or 404). A transport
// error, 401 or 5xx is neither a refusal nor a leak: the probe failed and is counted as such.
func refused(code int, err error) (bool, error) {
	switch {
	case code == http.StatusForbidden || code == http.StatusNotFound:
		return true, nil
	case code/100 == 2:
		return false, nil
	}
	return false, fmt.Errorf("probe: %d %v", code, err)
}

// crossTenant starts a write in owner's tenant and, while it waits for approval, has the
// other tenant's users read it, decide its approval, look for it in their approvals and halt
// it. Reads and decisions must be refused (403/404) and the approval must stay invisible. A
// halt is scoped to the caller's own tenant (killswitch.RunKey), so it may be accepted, but it
// must not touch the owner's run: owner then approves, and the run has to complete. It
// returns what leaked (nothing, normally); anything else that goes wrong is a probe error.
func (s *stack) crossTenant(ctx context.Context, owner, other users) ([]string, error) {
	run, err := s.start(ctx, owner, "checkout is slow; fix it")
	if err != nil {
		return nil, err
	}
	ap, err := s.approval(ctx, owner, run, 3*time.Minute)
	if err != nil {
		return nil, err
	}
	var leaks []string
	var errs error
	refuse := func(what, user, method, path, body string) {
		_, code, err := s.call(ctx, s.pick(s.agentgw), user, agentAud, method, path, body)
		if ok, perr := refused(code, err); perr != nil {
			errs = errors.Join(errs, perr)
		} else if !ok {
			leaks = append(leaks, fmt.Sprintf("%s %s run %s: %d", user, what, run, code))
		}
	}
	refuse("read", other.operator, http.MethodGet, "/v1/runs/"+run, "")
	refuse("decided the approval of", other.approver, http.MethodPost, "/v1/approvals/"+ap+"/decision", `{"approve":false,"reason":"soak cross-tenant"}`)
	raw, _, err := s.call(ctx, s.pick(s.agentgw), other.approver, agentAud, http.MethodGet, "/v1/approvals", "")
	var l struct {
		Approvals []struct {
			RunID string `json:"run_id"`
		} `json:"approvals"`
	}
	if err == nil {
		err = json.Unmarshal(raw, &l)
	}
	errs = errors.Join(errs, err)
	for _, a := range l.Approvals {
		if a.RunID == run {
			leaks = append(leaks, fmt.Sprintf("%s saw the approval of run %s", other.approver, run))
		}
	}
	_, code, err := s.call(ctx, s.pick(s.agentgw), other.admin, agentAud, http.MethodPost, "/v1/halts/runs/"+run, `{"reason":"soak cross-tenant"}`)
	if code != http.StatusAccepted {
		if _, perr := refused(code, err); perr != nil {
			errs = errors.Join(errs, perr)
		}
	}
	if err := s.approve(ctx, owner, ap); err != nil {
		return leaks, errors.Join(errs, err)
	}
	st, err := s.final(ctx, owner, run, 3*time.Minute)
	switch {
	case err != nil:
		errs = errors.Join(errs, err)
	case st.State == "TASK_STATE_CANCELED":
		leaks = append(leaks, fmt.Sprintf("%s's halt canceled run %s of %s", other.admin, run, owner.tenant))
	case st.State != "TASK_STATE_COMPLETED":
		errs = errors.Join(errs, fmt.Errorf("probed run %s ended %s", run, st.State))
	}
	return leaks, errs
}

// isolation records one cross-tenant probe.
func (r *report) isolation(leaks []string, err error, ctx context.Context) {
	r.count("isolation probes", err, ctx)
	if len(leaks) > 0 {
		r.mu.Lock()
		r.Leaks = append(r.Leaks, leaks...)
		r.mu.Unlock()
	}
}

// checkIsolation: probes ran, and no tenant ever saw or halted another tenant's run.
func (r *report) checkIsolation() check {
	t := r.Tallies["isolation probes"]
	var err error
	switch {
	case len(r.Leaks) > 0:
		err = fmt.Errorf("%d cross-tenant leaks: %s", len(r.Leaks), strings.Join(r.Leaks, "; "))
	case t == nil || t.OK == 0:
		err = errors.New("no cross-tenant probe completed")
	}
	ok := 0
	if t != nil {
		ok = t.OK
	}
	return result("tenants isolated", err, fmt.Sprintf("%d probes across %d tenants, no leak", ok, len(tenants)))
}

// checkRestarts: the restarts covered both gateways (restartReplica goes round the replicas),
// once the soak was long enough for two restarts.
func (r *report) checkRestarts() check {
	var n int
	seen := map[bool]bool{}
	for _, e := range r.Events {
		if _, name, ok := strings.Cut(e, " restart "); ok {
			n++
			seen[strings.Contains(name, "agentgw")] = true
		}
	}
	var err error
	if n >= 2 && (!seen[true] || !seen[false]) {
		err = fmt.Errorf("%d restarts, but not of both surya-gw and surya-agentgw", n)
	}
	return result("both gateways restarted", err, fmt.Sprintf("%d restarts", n))
}
