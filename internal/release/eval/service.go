package eval

import (
	"context"
	"crypto/rand"
	"fmt"
	"net/http"

	"go.temporal.io/sdk/client"

	"github.com/NagaRameshKB/surya/internal/authz"
	"github.com/NagaRameshKB/surya/internal/httpx"
	"github.com/NagaRameshKB/surya/internal/orchestrator"
	"github.com/NagaRameshKB/surya/internal/release"
	"github.com/NagaRameshKB/surya/internal/runs"
	"github.com/NagaRameshKB/surya/internal/tenancy"
)

// Starter is the subset of client.Client used to start eval runs.
type Starter interface {
	ExecuteWorkflow(ctx context.Context, o client.StartWorkflowOptions, wf any, args ...any) (client.WorkflowRun, error)
}

// Tickets is satisfied by *runs.Store.
type Tickets interface {
	IssueTickets(ctx context.Context, evaluation, digest string, list []runs.Ticket) ([]runs.Ticket, error)
	Outcomes(ctx context.Context, evaluation string) ([]runs.Outcome, error)
}

// Service starts eval runs (release.evaluate) in testing environments.
type Service struct {
	Releases Releases
	Authz    release.Authorizer
	Temporal Starter
	Runs     Tickets // the cases of external agents
}

// Started acknowledges an eval run; its result is listed by GET /v1/releases/evaluations.
type Started struct {
	ID     string `json:"id"`
	Digest string `json:"digest"`
	// Tickets are the cases of external agents: their team starts one run with each.
	Tickets []runs.Ticket `json:"tickets"`
}

// Start evaluates digest, which must be the current release of the caller's testing env.
func (s *Service) Start(ctx context.Context, digest string) (Started, error) {
	p, err := tenancy.From(ctx)
	if err != nil {
		return Started{}, err
	}
	res := authz.Resource{TenantID: p.TenantID, EnvironmentID: p.EnvironmentID, EnvKind: p.EnvKind}
	if _, err := s.Authz.Authorize(ctx, "release.evaluate", res); err != nil {
		return Started{}, fmt.Errorf("%w: %v", release.ErrForbidden, err)
	}
	_, pack, env, err := s.Releases.Current(ctx, digest)
	switch {
	case err != nil:
		return Started{}, err
	case env.Kind != "testing":
		return Started{}, fmt.Errorf("%w: evaluations run only in testing environments", release.ErrForbidden)
	}
	in := Input{EvalID: newID(), TenantID: p.TenantID, EnvironmentID: p.EnvironmentID, Digest: digest, RequestedBy: p.Subject}
	out := Started{ID: in.EvalID, Digest: digest, Tickets: []runs.Ticket{}}
	if list := tickets(external(pack, expand(pack, in.EvalID))); len(list) > 0 {
		if env.AgentRegistration != "required" { // without it the gateways cannot tell which agent calls
			return Started{}, fmt.Errorf("%w: external agents are evaluated only where agent_registration is required", release.ErrGate)
		}
		if out.Tickets, err = s.Runs.IssueTickets(ctx, in.EvalID, digest, list); err != nil {
			return Started{}, err
		}
	}
	_, err = s.Temporal.ExecuteWorkflow(ctx, client.StartWorkflowOptions{
		ID: "eval-" + in.EvalID, TaskQueue: orchestrator.TaskQueue,
	}, WorkflowName, in)
	return out, err
}

func newID() string {
	b := make([]byte, 16)
	_, _ = rand.Read(b)
	b[6], b[8] = b[6]&0x0f|0x40, b[8]&0x3f|0x80
	return fmt.Sprintf("%x-%x-%x-%x-%x", b[0:4], b[4:6], b[6:8], b[8:10], b[10:])
}

// Routes registers POST /v1/releases/evaluations {"digest"} and GET /v1/releases/evaluations.
func (s *Service) Routes(mux *http.ServeMux, authn func(http.Handler) http.Handler, list func(context.Context) ([]release.EvalRun, error)) {
	mux.Handle("POST /v1/releases/evaluations", authn(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		var body struct {
			Digest string `json:"digest"`
		}
		if err := httpx.DecodeJSON(w, r, 1024, &body); err != nil {
			release.WriteError(w, release.ErrInvalid)
			return
		}
		st, err := s.Start(r.Context(), body.Digest)
		if err != nil {
			release.WriteError(w, err)
			return
		}
		httpx.WriteJSON(w, http.StatusAccepted, st)
	})))
	mux.Handle("GET /v1/releases/evaluations", authn(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		runs, err := list(r.Context())
		if err != nil {
			release.WriteError(w, err)
			return
		}
		httpx.WriteJSON(w, http.StatusOK, map[string]any{"evaluations": runs})
	})))
}
