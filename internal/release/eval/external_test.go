package eval

import (
	"context"
	"errors"
	"strings"
	"testing"

	"go.temporal.io/sdk/workflow"

	"github.com/NagaRameshKB/surya/contracts"
	suryav1 "github.com/NagaRameshKB/surya/gen/go/surya/v1"
	"github.com/NagaRameshKB/surya/internal/authz"
	"github.com/NagaRameshKB/surya/internal/release"
	"github.com/NagaRameshKB/surya/internal/runs"
	"github.com/NagaRameshKB/surya/internal/tenancy"
)

// externalPack is the reference pack with an external agent refunds, which gets the cases at move.
func externalPack(t *testing.T, move ...int) *contracts.Pack {
	pack := referencePack(t)
	ext := pack.Agents["triage"]
	ext.Name, ext.Runtime = "refunds", "external"
	pack.Agents["refunds"] = ext
	for _, i := range move {
		pack.Evals[i].Agent = "refunds"
	}
	return pack
}

// seenRuns answers each look at the tickets with the next entry of looks, then with the last one.
type seenRuns struct {
	looks  [][]runs.Outcome
	n      int
	issued []runs.Ticket
	err    error
}

func (s *seenRuns) IssueTickets(_ context.Context, _, _ string, list []runs.Ticket) ([]runs.Ticket, error) {
	s.issued = append(s.issued, list...)
	return list, s.err
}

func (s *seenRuns) Outcomes(context.Context, string) ([]runs.Outcome, error) {
	look := s.looks[min(s.n, len(s.looks)-1)]
	s.n++
	return look, s.err
}

// noExternal fails the test if SURYA starts the external agent itself.
func noExternal(t *testing.T) func(workflow.Context, *suryav1.AgentRunInput) (*suryav1.AgentRunResult, error) {
	return func(ctx workflow.Context, in *suryav1.AgentRunInput) (*suryav1.AgentRunResult, error) {
		if in.GetAgent() == "refunds" {
			t.Error("started the external agent")
		}
		return agentRun(ctx, in)
	}
}

// good is what the gateways see of an agent that handles case i of the reference pack.
func good(i int, c contracts.EvalCase) runs.Outcome {
	return runs.Outcome{
		Index: i, Started: true, Over: true, State: runs.StateCompleted,
		Calls: c.Calls, Proposals: c.Proposes, Answer: "result: " + c.AnswerContains,
	}
}

func TestExternalCasesAreGradedFromTheGateways(t *testing.T) {
	pack := externalPack(t, 0, 1)
	pass := []runs.Outcome{good(0, pack.Evals[0]), good(1, pack.Evals[1])}
	with := func(edit func(*runs.Outcome)) []runs.Outcome {
		o := []runs.Outcome{pass[0], pass[1]}
		edit(&o[1])
		return o
	}
	for name, c := range map[string]struct {
		looks [][]runs.Outcome
		want  string // of the second case; "" passes
	}{
		"passes":            {[][]runs.Outcome{pass}, ""},
		"passes after days": {[][]runs.Outcome{{{Index: 0}, {Index: 1}}, with(func(o *runs.Outcome) { o.Over, o.State = false, runs.StateWorking }), pass}, ""},
		"never started":     {[][]runs.Outcome{with(func(o *runs.Outcome) { *o = runs.Outcome{Index: 1, Over: true} })}, "did not run"},
		"never finished":    {[][]runs.Outcome{with(func(o *runs.Outcome) { o.State = runs.StateWorking })}, "did not finish"},
		"says it failed":    {[][]runs.Outcome{with(func(o *runs.Outcome) { o.State = runs.StateFailed })}, "state"},
		"made no call":      {[][]runs.Outcome{with(func(o *runs.Outcome) { o.Calls = nil })}, "missing call"},
	} {
		f := &fakeReleases{pack: pack, digest: digest, kind: "testing"}
		s := &seenRuns{looks: c.looks}
		run, err := runEvalWith(t, f, s, noExternal(t))
		if err != nil || run.Passed != (c.want == "") || run.CasesTotal != 2 || s.n != len(c.looks) || len(f.recorded) != 1 {
			t.Fatalf("%s: %+v %v after %d looks", name, run, err, s.n)
		}
		if got := run.Results[1]; got.Passed != run.Passed || !strings.Contains(got.Detail, c.want) || got.Name != pack.Evals[1].Name {
			t.Errorf("%s: %+v", name, got)
		}
	}
}

func TestExternalAgentNeedsACase(t *testing.T) {
	f := &fakeReleases{pack: externalPack(t), digest: digest, kind: "testing"}
	run, err := runEval(t, f, noExternal(t))
	if err != nil || run.Passed || run.CasesTotal-run.CasesPassed != 1 {
		t.Fatalf("%+v %v", run, err)
	}
}

// A grade that cannot be trusted is no grade: nothing is recorded.
func TestExternalGradeNeedsMatchingTickets(t *testing.T) {
	pack := externalPack(t, 1)
	ok := good(1, pack.Evals[1])
	wrong := ok
	wrong.Index = 0
	for name, s := range map[string]*seenRuns{
		"no tickets":     {looks: [][]runs.Outcome{nil}},
		"another case's": {looks: [][]runs.Outcome{{wrong}}},
		"outage":         {looks: [][]runs.Outcome{{ok}}, err: runs.ErrUnavailable},
	} {
		f := &fakeReleases{pack: pack, digest: digest, kind: "testing"}
		if _, err := runEvalWith(t, f, s, noExternal(t)); err == nil || len(f.recorded) != 0 {
			t.Errorf("%s: %v, recorded %+v", name, err, f.recorded)
		}
	}
	a := &Activities{Releases: &fakeReleases{pack: pack, digest: "sha256:other", kind: "testing"}, Runs: &seenRuns{looks: [][]runs.Outcome{{ok}}}}
	if _, err := a.EvalExternal(context.Background(), Input{Digest: digest, TenantID: "t", EnvironmentID: "e"}); err == nil {
		t.Error("graded a release that is no longer current")
	}
}

func TestStartIssuesTickets(t *testing.T) {
	az, err := authz.New(context.Background())
	if err != nil {
		t.Fatal(err)
	}
	pack := externalPack(t, 1)
	f := &fakeReleases{pack: pack, digest: digest, kind: "testing", reg: "report"}
	st, seen := &fakeStarter{}, &seenRuns{}
	s := &Service{Releases: f, Authz: az, Temporal: st, Runs: seen}
	ctx := tenancy.WithPrincipal(context.Background(), tenancy.Principal{
		Issuer: "i", Subject: "dev1", TenantID: "11111111-1111-4111-8111-111111111111",
		EnvironmentID: "22222222-2222-4222-8222-222222222222", EnvKind: "testing", Roles: []string{"developer"},
	})
	if _, err := s.Start(ctx, digest); !errors.Is(err, release.ErrGate) || len(seen.issued)+len(st.opts) != 0 {
		t.Fatalf("where nobody knows which agent calls: %v", err)
	}
	f.reg = "required"
	got, err := s.Start(ctx, digest)
	if err != nil || len(got.Tickets) != 1 || len(st.opts) != 1 {
		t.Fatalf("%+v %v", got, err)
	}
	if tk := got.Tickets[0]; tk.Agent != "refunds" || tk.Case != pack.Evals[1].Name || tk.Goal != pack.Evals[1].Goal || tk.Index != 1 {
		t.Fatalf("ticket %+v", tk)
	}
	seen.err = runs.ErrUnavailable
	if _, err := s.Start(ctx, digest); !errors.Is(err, runs.ErrUnavailable) || len(st.opts) != 1 {
		t.Fatalf("started without its tickets: %v", err)
	}
}
