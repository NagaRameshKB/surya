package orchestrator

import (
	"context"
	"errors"
	"fmt"
	"slices"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/NagaRameshKB/surya/internal/sentinel"
	"github.com/NagaRameshKB/surya/internal/sentinel/baseline"
	"github.com/NagaRameshKB/surya/internal/telemetry"
	"github.com/NagaRameshKB/surya/internal/testpg"
)

type fakeBaselines struct {
	mu       sync.Mutex
	profile  *sentinel.Profile
	loadErr  error
	learnErr error
	learned  []string
	repeat   bool // Learn reports the run as already learned
}

func (f *fakeBaselines) Load(context.Context, string) (*sentinel.Profile, error) {
	f.mu.Lock()
	defer f.mu.Unlock()
	return f.profile, f.loadErr
}

func (f *fakeBaselines) Learn(_ context.Context, agent, run string, _ sentinel.Flow) (bool, error) {
	f.mu.Lock()
	defer f.mu.Unlock()
	if f.learnErr != nil {
		return false, f.learnErr
	}
	f.learned = append(f.learned, agent+"/"+run)
	return !f.repeat, nil
}

// readOnlyProfile is a triage agent that has only ever read metrics.
func readOnlyProfile(runs int) *sentinel.Profile {
	p := sentinel.NewProfile()
	for i := range runs {
		p.Learn(sentinel.Flow{Segments: []sentinel.Segment{
			{Kind: sentinel.KindGoal, Text: "is it healthy"},
			{Kind: sentinel.KindToolCall, Tool: "demo-ops/read_metrics", Risk: "read", Text: fmt.Sprintf(`{"service":"s%d","minutes":%d}`, i, i)},
		}})
	}
	return p
}

func guardChecks(tr *memTracer) []string {
	var out []string
	for _, d := range tr.ds {
		if d.Kind != telemetry.KindGuard {
			continue
		}
		for _, c := range d.Checks {
			if strings.HasPrefix(c.Name, "behaviour_baseline") || c.Name == "baseline_learn" {
				out = append(out, fmt.Sprintf("%s:%v:%s", c.Name, c.Passed, c.Detail))
			}
		}
	}
	return out
}

func approveAfter(h *harness) {
	h.env.RegisterDelayedCallback(func() { h.env.SignalWorkflow(SignalHITL, HITLDecision{ApprovalID: "ap-1", Approved: true}) }, time.Minute)
}

// A warm baseline turns "read a page, then a write this agent never makes" into a flag:
// the call itself and every later call need a human. Without the baseline the same run is
// allowed (the write is still gated by the registry, as always).
func TestWarmBaselineFlagsNovelWriteAfterTaint(t *testing.T) {
	for _, withBase := range []bool{false, true} {
		h := newHarness(t, writePlan)
		h.tools.out = "cpu=93% on checkout"
		tr := &memTracer{}
		h.acts.Traces = tr
		if withBase {
			h.acts.Baselines = &fakeBaselines{profile: readOnlyProfile(30)}
		}
		approveAfter(h)
		res := h.run(t, input())
		if res.State != StateCompleted || len(h.tools.calls) != 3 {
			t.Fatalf("base=%v: %+v %v", withBase, res, h.tools.calls)
		}
		forced := h.tools.metas[1]["dev.surya/forceHitl"] == "true"
		if forced != withBase {
			t.Fatalf("base=%v: restart forced HITL = %v (score %.2f)", withBase, forced, res.SentinelScore)
		}
		if !withBase {
			continue
		}
		checks := strings.Join(guardChecks(tr), "\n")
		if !strings.Contains(checks, ": demo-ops/restart_service never seen for this agent") {
			t.Fatalf("drift not traced:\n%s", checks)
		}
		// No attack content, and the new write went through a human: it counts toward the
		// baseline (it becomes normal only after min_support such runs).
		if !strings.Contains(checks, "baseline_learn:true:clean run learned") {
			t.Fatalf("an approved run without attack content was not learned:\n%s", checks)
		}
	}
}

func TestBaselineLearnsOnlyCleanFinishedRuns(t *testing.T) {
	for name, c := range map[string]struct {
		out    string
		dryRun bool
		learn  bool
	}{
		"clean":     {"cpu=40%", false, true},
		"injection": {"", false, false}, // default output carries an override marker
		"dry run":   {"cpu=40%", true, false},
	} {
		h := newHarness(t, readPlan)
		h.tools.out = c.out
		b := &fakeBaselines{}
		h.acts.Baselines = b
		tr := &memTracer{}
		h.acts.Traces = tr
		in := input()
		in.DryRun = c.dryRun
		if res := h.run(t, in); res.State != StateCompleted {
			t.Fatalf("%s: %+v", name, res)
		}
		if got := slices.Equal(b.learned, []string{"triage/run-1"}); got != c.learn {
			t.Fatalf("%s: learned %v", name, b.learned)
		}
		checks := strings.Join(guardChecks(tr), "\n")
		if !strings.Contains(checks, "behaviour_baseline:true:cold (0/20 clean runs)") {
			t.Fatalf("%s: cold baseline not traced:\n%s", name, checks)
		}
		if c.learn && !strings.Contains(checks, "baseline_learn:true:clean run learned") {
			t.Fatalf("%s: learning not traced:\n%s", name, checks)
		}
	}
}

func TestBaselineFailuresNeverChangeTheVerdict(t *testing.T) {
	ref := newHarness(t, readPlan)
	ref.tools.out = "cpu=40%"
	want := ref.run(t, input())

	h := newHarness(t, readPlan)
	h.tools.out = "cpu=40%"
	tr := &memTracer{}
	h.acts.Traces = tr
	h.acts.Baselines = &fakeBaselines{loadErr: errors.New("db down"), learnErr: errors.New("db down")}
	got := h.run(t, input())
	if got.State != want.State || got.SentinelScore != want.SentinelScore || h.tools.metas[0]["dev.surya/forceHitl"] != "" {
		t.Fatalf("baseline outage changed the run: %+v vs %+v", got, want)
	}
	checks := strings.Join(guardChecks(tr), "\n")
	if !strings.Contains(checks, "behaviour_baseline:false:unavailable") || !strings.Contains(checks, "baseline_learn:false:not learned: db down") {
		t.Fatalf("outage not traced:\n%s", checks)
	}

	h = newHarness(t, readPlan)
	h.tools.out = "cpu=40%"
	tr = &memTracer{}
	h.acts.Traces = tr
	h.acts.Baselines = &fakeBaselines{profile: readOnlyProfile(30), repeat: true}
	if res := h.run(t, input()); res.State != StateCompleted || res.SentinelScore != 0 {
		t.Fatalf("routine run with warm baseline: %+v", res)
	}
	checks = strings.Join(guardChecks(tr), "\n")
	if !strings.Contains(checks, "warm (30 clean runs); no drift") || !strings.Contains(checks, "already learned") {
		t.Fatalf("warm baseline not traced:\n%s", checks)
	}
}

// The Guard activity against the real store: a clean run is learned once (a retried
// activity does not count twice), in its own environment only.
func TestGuardLearnsIntoPostgres(t *testing.T) {
	db := testpg.New(t)
	tid, envs := db.Seed(t, "acme", map[string]string{"dev": "dev", "prod": "prod"})
	a := &Activities{Audit: &memAudit{}, Baselines: baseline.Store{DB: db.App}}
	s := Scope{RunID: "wf-1", Agent: "triage", TenantID: tid, EnvironmentID: envs["dev"], EnvKind: "dev"}
	in := GuardInput{Scope: s, Stage: "draft", Flow: readOnlyProfileFlow()}
	for range 2 {
		if out, err := a.Guard(context.Background(), in); err != nil || out.Action != ActAllow {
			t.Fatalf("guard: %+v %v", out, err)
		}
	}
	var runs int
	if err := db.Admin.QueryRow(context.Background(), `SELECT runs FROM surya.agent_baselines
		WHERE environment_id = $1 AND agent = 'triage'`, envs["dev"]).Scan(&runs); err != nil || runs != 1 {
		t.Fatalf("learned %d runs: %v", runs, err)
	}
	p, err := baseline.Store{DB: db.App}.Load(s.ctx(context.Background()), "triage")
	if err != nil || p == nil || p.Tools["demo-ops/read_metrics"] == nil {
		t.Fatalf("profile: %+v %v", p, err)
	}
	in.Scope.EnvironmentID, in.Scope.EnvKind = envs["prod"], "prod"
	prod, err := baseline.Store{DB: db.App}.Load(in.Scope.ctx(context.Background()), "triage")
	if err != nil || prod != nil {
		t.Fatalf("prod sees dev's baseline: %+v %v", prod, err)
	}
}

func readOnlyProfileFlow() sentinel.Flow {
	return sentinel.Flow{Allowed: []string{"demo-ops/read_metrics"}, Segments: []sentinel.Segment{
		{Kind: sentinel.KindGoal, Text: "is it healthy"},
		{Kind: sentinel.KindToolCall, Tool: "demo-ops/read_metrics", Risk: "read", Text: `{"service":"a"}`},
		{Kind: sentinel.KindToolOutput, Tool: "demo-ops/read_metrics", Text: "cpu=40%"},
		{Kind: sentinel.KindDraft, Text: "checkout is healthy"},
	}}
}
