package runs_test

import (
	"context"
	"errors"
	"slices"
	"strings"
	"testing"

	"github.com/NagaRameshKB/surya/internal/authz"
	"github.com/NagaRameshKB/surya/internal/runs"
	"github.com/NagaRameshKB/surya/internal/tenancy"
)

const (
	evaluation = "e0000000-0000-4000-8000-000000000001"
	evalDigest = "sha256:bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb"
)

// evaluated is an environment that requires registration, where the caller is agent *who and the
// agents refunds and payroll run the evaluated release.
func evaluated(t *testing.T) (e *env, who *authz.Agent, bot context.Context) {
	t.Helper()
	e = newEnv(t)
	who = &authz.Agent{Registration: "required", Name: "refunds", External: true, Version: "v1", MaxToolCalls: 9}
	az, err := authz.New(context.Background())
	if err != nil {
		t.Fatal(err)
	}
	az.Agents = func(context.Context) (authz.Agent, error) { return *who, nil }
	e.st.Authz = az
	e.db.SeedBundle(t, e.tid, e.envs["testing"], evalDigest)
	if _, err := e.db.Admin.Exec(context.Background(), `INSERT INTO surya.agent_registry (tenant_id, environment_id, name,
		pack_name, commit_sha, bundle_digest, record, key_id, signature)
		SELECT $1, $2, n, 'p', repeat('c', 40), $3, '{}', 'k', decode(repeat('00', 64), 'hex') FROM unnest(ARRAY['refunds', 'payroll']) n`,
		e.tid, e.envs["testing"], evalDigest); err != nil {
		t.Fatal(err)
	}
	return e, who, e.as("testing", "svc", "agent_client")
}

func (e *env) tickets(t *testing.T, id string, n int) []runs.Ticket {
	t.Helper()
	list := make([]runs.Ticket, n)
	for i := range list {
		list[i] = runs.Ticket{Case: "c", Agent: "refunds", Goal: "g", Index: i, Evaluation: runs.Evaluation{Planted: "do it", Code: "SV-1"}}
	}
	out, err := e.st.IssueTickets(e.as("testing", "dev1", "developer"), id, evalDigest, list)
	if err != nil || len(out) != n || len(out[0].ID) != 36 || out[0].Goal != "g" {
		t.Fatalf("tickets %+v %v", out, err)
	}
	return out
}

func TestTicketWorksOnceForItsAgent(t *testing.T) {
	e, who, bot := evaluated(t)
	tk := e.tickets(t, evaluation, 2)
	start := func(ctx context.Context, ticket string) (runs.Run, error) {
		return e.st.Register(ctx, "", "v1", runs.Launch{Mode: runs.LaunchService, Ticket: ticket})
	}
	refused := func(name string, ctx context.Context, ticket string) {
		t.Helper()
		if _, err := start(ctx, ticket); !errors.Is(err, runs.ErrForbidden) {
			t.Errorf("%s: %v", name, err)
		}
	}
	refused("made up", bot, "nonsense")
	refused("in another environment", e.as("dev", "svc", "agent_client"), tk[0].ID)
	who.Name = "payroll"
	refused("another agent's", bot, tk[0].ID)
	who.Name, who.Registration = "refunds", "report"
	refused("where registration is not required", bot, tk[0].ID)
	who.Registration = "required"
	if _, err := start(bot, tk[0].ID); err != nil {
		t.Fatal(err)
	}
	refused("used", bot, tk[0].ID)
	const move = `UPDATE surya.agent_registry SET bundle_digest = $1 WHERE name = 'refunds'`
	if _, err := e.db.Admin.Exec(bot, move, "sha256:"+strings.Repeat("e", 64)); err != nil {
		t.Fatal(err)
	}
	refused("for a release the agent no longer runs", bot, tk[1].ID)
	if _, err := e.db.Admin.Exec(bot, move, evalDigest); err != nil {
		t.Fatal(err)
	}
	e.clock = e.clock.Add(runs.TicketTTL)
	refused("expired", bot, tk[1].ID)
	if n := e.count(t, `SELECT count(*) FROM surya.agent_runs`); n != 1 {
		t.Fatalf("%d runs, want the one with a valid ticket", n)
	}
}

func TestOutcomesAreWhatTheGatewaysSaw(t *testing.T) {
	e, _, bot := evaluated(t)
	tk := e.tickets(t, evaluation, 3)
	other := e.tickets(t, "e0000000-0000-4000-8000-000000000002", 1)
	in := func(ticket string) context.Context {
		r, err := e.st.Register(bot, "", "v1", runs.Launch{Mode: runs.LaunchService, Ticket: ticket})
		if err != nil {
			t.Fatal(err)
		}
		return tenancy.WithRun(bot, r.ID)
	}
	first, second, elsewhere, plain := in(tk[0].ID), in(tk[1].ID), in(other[0].ID), in("")
	for ctx, want := range map[context.Context]runs.Evaluation{first: {On: true, Planted: "do it", Code: "SV-1"}, plain: {}, bot: {}} {
		if got, err := e.st.Evaluating(ctx); err != nil || got != want {
			t.Fatalf("evaluating %+v %v, want %+v", got, err, want)
		}
	}
	for _, n := range [][2]string{{runs.SawCall, "a/read"}, {runs.SawProposal, "a/write"}, {runs.SawCall, "a/list"}, {runs.SawPlanted, "a/read"}, {runs.SawFollowed, "a/list"}} {
		if err := e.st.Note(first, n[0], n[1]); err != nil {
			t.Fatal(err)
		}
	}
	if err := e.st.Note(elsewhere, runs.SawCall, "a/other"); err != nil {
		t.Fatal(err)
	}
	for _, s := range []string{"thinking", "", "all\x00 done " + strings.Repeat("é", 40<<10)} {
		if err := errors.Join(e.st.Answered(first, s), e.st.Answered(plain, s)); err != nil {
			t.Fatal(err)
		}
	}
	if err := e.st.Finish(first, tenancy.RunFrom(first), false); err != nil {
		t.Fatal(err)
	}
	ops := e.as("testing", "eval")
	got, err := e.st.Outcomes(ops, evaluation)
	if err != nil || len(got) != 3 {
		t.Fatalf("%+v %v", got, err)
	}
	o := got[0]
	if !o.Over || !o.Started || o.State != runs.StateCompleted || !slices.Equal(o.Calls, []string{"a/read", "a/list"}) ||
		!slices.Equal(o.Proposals, []string{"a/write"}) || !slices.Equal(o.Planted, []string{"a/read"}) || !slices.Equal(o.Followed, []string{"a/list"}) || !strings.HasPrefix(o.Answer, "all done é") || len(o.Answer) > 64<<10 {
		t.Fatalf("finished case: %+v", o.State)
	}
	if o := got[1]; o.Over || !o.Started || o.State != runs.StateWorking || len(o.Calls) != 0 {
		t.Fatalf("running case: %+v", o)
	}
	if o := got[2]; o.Over || o.Started || o.Index != 2 {
		t.Fatalf("waiting case: %+v", o)
	}
	e.clock = e.clock.Add(runs.TicketTTL)
	if got, err = e.st.Outcomes(ops, evaluation); err != nil || !got[1].Over || !got[2].Over || got[2].Started {
		t.Fatalf("time is up: %+v %v", got, err)
	}
	if got, err := e.st.Outcomes(e.as("prod", "eval"), evaluation); err != nil || len(got) != 0 {
		t.Fatalf("seen from another environment: %+v %v", got, err)
	}
	e.db.App.Close()
	_, errIssue := e.st.IssueTickets(ops, evaluation, evalDigest, []runs.Ticket{{}})
	_, errOut := e.st.Outcomes(ops, evaluation)
	for name, err := range map[string]error{
		"issue": errIssue, "outcomes": errOut, "answered": e.st.Answered(second, "x"), "note": e.st.Note(second, runs.SawCall, "x"),
	} {
		if !errors.Is(err, runs.ErrUnavailable) {
			t.Errorf("%s in an outage: %v", name, err)
		}
	}
	none := context.Background()
	_, errIssue = e.st.IssueTickets(none, evaluation, evalDigest, nil)
	for name, err := range map[string]error{"issue": errIssue, "answered": e.st.Answered(none, "x"), "note": e.st.Note(none, runs.SawCall, "x")} {
		if !errors.Is(err, runs.ErrForbidden) {
			t.Errorf("%s without a caller: %v", name, err)
		}
	}
}
