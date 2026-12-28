//go:build soak

package soak

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"os"
	"path/filepath"
	"runtime"
	"sync"
	"time"
)

// tally counts outcomes of one kind of operation and keeps its last errors.
type tally struct {
	OK         int      `json:"ok"`
	Failed     int      `json:"failed"`
	LastErrors []string `json:"last_errors,omitempty"`
}

// report is what the soak uploads (soak-reports/<run>/report.json) and OSS-06 reuses.
type report struct {
	mu       sync.Mutex
	Status   string                 `json:"status"` // pass | fail (interrupted is written by bootstrap.sh)
	Commit   string                 `json:"commit"`
	Started  time.Time              `json:"started"`
	Ended    time.Time              `json:"ended"`
	Duration string                 `json:"duration"`
	Host     map[string]string      `json:"host"`
	Command  string                 `json:"command"`
	Tallies  map[string]*tally      `json:"tallies"`
	Hourly   map[int]int            `json:"successful_runs_by_hour"`
	Halted   []string               `json:"halted_runs"`
	Admitted int                    `json:"streams_admitted_over_limit"`
	Leaks    []string               `json:"cross_tenant_leaks"`
	Events   []string               `json:"events"`
	Memory   map[string][]memSample `json:"memory"`
	Checks   []check                `json:"checks"`
}

func newReport(d time.Duration) *report {
	host, _ := os.Hostname()
	return &report{
		Commit: os.Getenv("SOAK_COMMIT"), Started: time.Now().UTC(), Duration: d.String(),
		Host: map[string]string{
			"hostname": host, "cpus": fmt.Sprint(runtime.NumCPU()),
			"instance_type": os.Getenv("SOAK_INSTANCE_TYPE"), "market": os.Getenv("SOAK_MARKET"),
		},
		Command: "test/soak/soak.sh " + d.String(),
		Tallies: map[string]*tally{}, Hourly: map[int]int{}, Memory: map[string][]memSample{},
	}
}

// count records one outcome; errors caused by the end of the soak itself are ignored.
func (r *report) count(kind string, err error, ctx context.Context) {
	if ctx.Err() != nil {
		return
	}
	r.mu.Lock()
	defer r.mu.Unlock()
	t := r.Tallies[kind]
	if t == nil {
		t = &tally{}
		r.Tallies[kind] = t
	}
	if err == nil {
		t.OK++
		return
	}
	t.Failed++
	t.LastErrors = append(t.LastErrors, time.Now().UTC().Format(time.TimeOnly)+" "+err.Error())
	if len(t.LastErrors) > 20 {
		t.LastErrors = t.LastErrors[1:]
	}
}

// run records one agent run, overall and for its tenant.
func (r *report) run(u users, err error, ctx context.Context) {
	r.count("runs", err, ctx)
	r.count("runs "+u.tenant, err, ctx)
	if err == nil && ctx.Err() == nil {
		r.mu.Lock()
		r.Hourly[int(time.Since(r.Started).Hours())]++
		r.mu.Unlock()
	}
}

func (r *report) halt(run string, err error, ctx context.Context) {
	r.count("halts", err, ctx)
	if run != "" { // the halt was accepted: the ledger must hold it, even if the run then misbehaved
		r.mu.Lock()
		r.Halted = append(r.Halted, run)
		r.mu.Unlock()
	}
}

func (r *report) event(what string, err error, ctx context.Context) {
	r.count("chaos", err, ctx)
	r.mu.Lock()
	defer r.mu.Unlock()
	line := time.Now().UTC().Format(time.RFC3339) + " " + what
	if err != nil {
		line += ": " + err.Error()
	}
	r.Events = append(r.Events, line)
}

// streamProbe holds the per-user stream limit open on a run that waits for approval, tries
// one more, then rejects the approval so the run ends.
func (r *report) streamProbe(ctx context.Context, s *stack, u users, limit int) {
	run, err := s.start(ctx, u, "checkout is slow; fix it")
	var ap string
	if err == nil {
		ap, err = s.approval(ctx, u, run, 3*time.Minute)
	}
	var admitted bool
	if err == nil {
		admitted, err = s.streams(ctx, u, run, limit, time.Minute)
	}
	if ap != "" {
		_, _, _ = s.call(context.WithoutCancel(ctx), s.pick(s.agentgw), u.approver, agentAud, http.MethodPost,
			"/v1/approvals/"+ap+"/decision", `{"approve":false,"reason":"soak stream probe"}`)
	}
	r.count("streams", err, ctx)
	if admitted {
		r.mu.Lock()
		r.Admitted++
		r.mu.Unlock()
	}
}

func (r *report) sample(ctx context.Context) {
	m, err := sampleMemory(ctx)
	if err != nil {
		r.count("memory samples", err, ctx)
		return
	}
	now := time.Now().UTC()
	r.mu.Lock()
	defer r.mu.Unlock()
	for name, b := range m {
		r.Memory[name] = append(r.Memory[name], memSample{At: now, Bytes: b})
	}
}

// finish runs the end-of-run checks and sets the status.
func (r *report) finish(ctx context.Context, s *stack, dir string, refs []string, started map[string]string,
	base time.Time, maxGrowth, minSuccess float64,
) {
	r.Ended = time.Now().UTC()
	r.Checks = append(r.Checks, checkLeases(ctx), checkHalts(ctx, r.Halted), checkAuditChains(ctx, dir), r.checkIsolation(), r.checkRestarts())
	r.Checks = append(r.Checks, checkNATS(ctx, dir)...)
	r.Checks = append(r.Checks, result("all replicas ready", s.ready(ctx), "6 of 6"))
	var restarted error
	for _, ref := range refs {
		if now, err := startedAt(ctx, ref); err != nil || now != started[ref] {
			restarted = errors.Join(restarted, fmt.Errorf("reference replica %s restarted (%s -> %s) %v", ref, started[ref], now, err))
		}
	}
	r.Checks = append(r.Checks, result("reference replicas never restarted", restarted, "surya-gw-1, surya-agentgw-1"))
	g, who, err := growth(r.Memory, refs, base)
	if err == nil && g > maxGrowth {
		err = fmt.Errorf("%s median working set grew %.1f%% from the first to the last hour after %s (limit %.0f%%)", who, 100*g, base.Format(time.TimeOnly), 100*maxGrowth)
	}
	r.Checks = append(r.Checks, result("memory growth", err, fmt.Sprintf("worst %s %+.1f%%", who, 100*g)))
	r.Checks = append(r.Checks, result("stream limit across replicas", r.overLimit(), "never exceeded"))
	r.Checks = append(r.Checks, r.successChecks(minSuccess)...)
	r.Status = "pass"
	for _, c := range r.Checks {
		if !c.OK {
			r.Status = "fail"
		}
	}
}

func (r *report) overLimit() error {
	if r.Admitted > 0 {
		return fmt.Errorf("a stream over the per-user limit was admitted %d times", r.Admitted)
	}
	return nil
}

// successChecks: runs and chat calls mostly succeed, and every full hour completed runs.
func (r *report) successChecks(minSuccess float64) []check {
	var out []check
	kinds := []string{"runs", "chat", "halts", "streams"}
	for _, u := range tenants {
		kinds = append(kinds, "runs "+u.tenant)
	}
	for _, kind := range kinds {
		t := r.Tallies[kind]
		var err error
		switch {
		case t == nil || t.OK == 0:
			err = fmt.Errorf("no successful %s", kind)
		case float64(t.OK)/float64(t.OK+t.Failed) < minSuccess:
			err = fmt.Errorf("%d of %d %s succeeded (minimum %.0f%%)", t.OK, t.OK+t.Failed, kind, 100*minSuccess)
		}
		detail := ""
		if t != nil {
			detail = fmt.Sprintf("%d of %d", t.OK, t.OK+t.Failed)
		}
		out = append(out, result(kind+" succeed", err, detail))
	}
	var err error
	for h := 0; h < int(r.Ended.Sub(r.Started).Hours()); h++ {
		if r.Hourly[h] == 0 {
			err = errors.Join(err, fmt.Errorf("no completed run in hour %d", h+1))
		}
	}
	return append(out, result("runs complete every hour", err, fmt.Sprint(r.Hourly)))
}

func (r *report) write(path string) error {
	if path == "" {
		return errors.New("no -soak.report path")
	}
	if err := os.MkdirAll(filepath.Dir(path), 0o750); err != nil {
		return err
	}
	r.mu.Lock()
	raw, err := json.MarshalIndent(r, "", "  ")
	r.mu.Unlock()
	if err != nil {
		return err
	}
	return writeAtomic(path, raw)
}
