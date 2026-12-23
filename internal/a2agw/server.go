package a2agw

import (
	"context"
	"encoding/json"
	"errors"
	"log/slog"
	"net/http"
	"regexp"
	"slices"
	"strings"

	suryav1 "github.com/NagaRameshKB/surya/gen/go/surya/v1"
	"github.com/NagaRameshKB/surya/internal/audit"
	"github.com/NagaRameshKB/surya/internal/authz"
	"github.com/NagaRameshKB/surya/internal/httpx"
	"github.com/NagaRameshKB/surya/internal/tenancy"
)

// Version is the A2A protocol version served.
const Version = "1.0"

// MaxMessage bounds the text a peer can send in one message.
const MaxMessage = 32 << 10

// Authorizer is satisfied by *authz.Authorizer.
type Authorizer interface {
	Decide(ctx context.Context, action string, res authz.Resource) (authz.Decision, error)
}

// Auditor is satisfied by audit.Recorder.
type Auditor interface {
	Record(ctx context.Context, ev audit.Event) error
}

// Runner starts and cancels orchestrator runs (a Temporal client in production).
type Runner interface {
	Start(ctx context.Context, in *suryav1.AgentRunInput) error
	Cancel(ctx context.Context, runID string) error
}

// Server serves one agent over A2A HTTP+JSON.
type Server struct {
	DB    tenancy.Beginner
	Authz Authorizer
	Audit Auditor
	Runs  Runner
	Agent string
	// Records resolves Agent's registration record. Where the environment requires
	// registration, the record's tools replace AllowedTools and ForceHITLTools.
	Records      Records
	AllowedTools []string
	// ForceHITLTools are the bindings with force_hitl: every call to them needs a human.
	ForceHITLTools []string
	Card           []byte // the signed Agent Card, served as is
	Log            *slog.Logger
	Halt           Halter   // kill switch (M4): no new runs while the platform is halted
	Governor       Governor // trigger storms, delegation depth and cycles (M4)
}

// Halter is satisfied by *killswitch.State.
type Halter interface {
	Halted(ctx context.Context) error
}

// Governor is satisfied by *governor.Bus.
type Governor interface {
	Check(ctx context.Context, kind suryav1.TelemetryKind, agent, tool, argsSHA string, chain []string) error
}

// Records is satisfied by *agents.Resolver.
type Records interface {
	BuiltIn(ctx context.Context, name string) (authz.Agent, error)
}

// MaxChain bounds the delegation chain a peer may declare.
const MaxChain = 8

var agentNameRE = regexp.MustCompile(`^[A-Za-z0-9:._@/-]{1,128}$`)

func (s *Server) log() *slog.Logger {
	if s.Log != nil {
		return s.Log
	}
	return slog.Default()
}

// Routes registers the card (public) and the operations (behind authn).
func (s *Server) Routes(mux *http.ServeMux, authn func(http.Handler) http.Handler) {
	mux.HandleFunc("GET /.well-known/agent-card.json", func(w http.ResponseWriter, _ *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		_, _ = w.Write(s.Card)
	})
	mux.Handle("POST /message:send", authn(versioned(http.HandlerFunc(s.send))))
	mux.Handle("GET /tasks/{id}", authn(versioned(http.HandlerFunc(s.get))))
	mux.Handle("POST /tasks/{op}", authn(versioned(http.HandlerFunc(s.cancel))))
}

// versioned enforces A2A-Version (an absent header means 0.3, which is not served).
func versioned(next http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Header.Get("A2A-Version") != Version {
			writeErr(w, http.StatusBadRequest, "INVALID_ARGUMENT", "VERSION_NOT_SUPPORTED", "A2A version not supported")
			return
		}
		next.ServeHTTP(w, r)
	})
}

// writeErr writes a google.rpc.Status with an ErrorInfo in the a2a-protocol.org domain.
func writeErr(w http.ResponseWriter, code int, status, reason, msg string) {
	httpx.WriteJSON(w, code, map[string]any{"error": map[string]any{
		"code": code, "status": status, "message": msg,
		"details": []any{map[string]any{
			"@type":  "type.googleapis.com/google.rpc.ErrorInfo",
			"reason": reason, "domain": "a2a-protocol.org",
		}},
	}})
}

// notFound is the single body for unknown, malformed and other callers' task ids.
func notFound(w http.ResponseWriter) {
	writeErr(w, http.StatusNotFound, "NOT_FOUND", "TASK_NOT_FOUND", "task not found")
}

// allowed reports whether the caller may perform action in its own environment. An error means
// the policy could not be evaluated (its environment lookup needs the database): never allowed,
// but not a denial either, so send can answer 503 instead of 403.
func (s *Server) allowed(ctx context.Context, action string) (bool, error) {
	p, err := tenancy.From(ctx)
	if err != nil {
		return false, nil // no principal: a plain denial
	}
	d, err := s.Authz.Decide(ctx, action, authz.Resource{TenantID: p.TenantID, EnvironmentID: p.EnvironmentID, EnvKind: p.EnvKind})
	if err != nil {
		return false, err
	}
	return d.Allow, nil
}

type sendRequest struct {
	Message struct {
		Metadata struct {
			// Delegation is the chain of agents that led to this request, outermost first.
			// It is peer-declared: it can only add hops (the peer itself is always appended),
			// which is enough to stop recursion between cooperating platforms.
			Delegation []string `json:"dev.surya/delegation"`
		} `json:"metadata"`
		MessageID string `json:"messageId"`
		Role      string `json:"role"`
		TaskID    string `json:"taskId"`
		Parts     []struct {
			Text *string         `json:"text"`
			Raw  json.RawMessage `json:"raw"`
			URL  json.RawMessage `json:"url"`
			Data json.RawMessage `json:"data"`
		} `json:"parts"`
	} `json:"message"`
}

// chain validates the declared delegation chain and appends the authenticated peer.
func (r sendRequest) chain(peer string) ([]string, bool) {
	c := r.Message.Metadata.Delegation
	if len(c) > MaxChain {
		return nil, false
	}
	for _, a := range c {
		if !agentNameRE.MatchString(a) {
			return nil, false
		}
	}
	return append(slices.Clone(c), peer), true
}

// goal extracts the peer's text; anything else is refused rather than silently dropped.
func (r sendRequest) goal() (string, bool) {
	m := r.Message
	if m.MessageID == "" || m.Role != "ROLE_USER" || m.TaskID != "" || len(m.Parts) == 0 {
		return "", false
	}
	var b strings.Builder
	for _, p := range m.Parts {
		if p.Text == nil || p.Raw != nil || p.URL != nil || p.Data != nil {
			return "", false
		}
		b.WriteString(*p.Text)
		b.WriteByte('\n')
	}
	g := strings.TrimSpace(b.String())
	return g, g != "" && len(g) <= MaxMessage
}

func (s *Server) send(w http.ResponseWriter, r *http.Request) {
	ctx := r.Context()
	may, err := s.allowed(ctx, "run.start")
	if err != nil {
		s.log().Error("a2a policy check failed", "err", err.Error())
		writeErr(w, http.StatusServiceUnavailable, "UNAVAILABLE", "UNAVAILABLE", "unavailable")
		return
	}
	if !may {
		writeErr(w, http.StatusForbidden, "PERMISSION_DENIED", "PERMISSION_DENIED", "not permitted")
		return
	}
	var req sendRequest
	dec := json.NewDecoder(http.MaxBytesReader(w, r.Body, 2*MaxMessage))
	goal, ok := "", false
	if dec.Decode(&req) == nil {
		goal, ok = req.goal()
	}
	if !ok {
		writeErr(w, http.StatusBadRequest, "INVALID_ARGUMENT", "INVALID_PARAMS", "message must be one user message of text parts")
		return
	}
	p, _ := tenancy.From(ctx)
	chain, ok := req.chain(p.Subject)
	if !ok {
		writeErr(w, http.StatusBadRequest, "INVALID_ARGUMENT", "INVALID_PARAMS", "invalid delegation metadata")
		return
	}
	if s.Halt == nil || s.Halt.Halted(tenancy.WithAgent(ctx, s.Agent)) != nil {
		writeErr(w, http.StatusServiceUnavailable, "UNAVAILABLE", "HALTED", "the platform or this agent is halted")
		return
	}
	if s.Governor == nil || s.Governor.Check(ctx, suryav1.TelemetryKind_TELEMETRY_KIND_RUN_START, s.Agent, "", "", chain) != nil {
		writeErr(w, http.StatusTooManyRequests, "RESOURCE_EXHAUSTED", "THROTTLED", "refused by the platform governor")
		return
	}
	allowed, force, ok := s.toolsOrRefuse(ctx, w)
	if !ok {
		return
	}
	t, err := s.create(ctx, p, goal)
	if err != nil {
		s.log().Error("a2a task create failed", "err", err.Error())
		writeErr(w, http.StatusServiceUnavailable, "UNAVAILABLE", "UNAVAILABLE", "unavailable")
		return
	}
	in := &suryav1.AgentRunInput{
		RunId: t.ID, Agent: s.Agent, Goal: goal, External: true, TenantId: p.TenantID,
		EnvironmentId: p.EnvironmentID, EnvKind: p.EnvKind, RequestedBy: p.Subject, AllowedTools: allowed,
		ForceHitlTools: force,
	}
	for _, a := range chain {
		in.Delegation = append(in.Delegation, &suryav1.DelegationLink{Agent: a, TenantId: p.TenantID})
	}
	if err := s.Runs.Start(ctx, in); err != nil {
		s.log().Error("a2a run start failed", "task", t.ID, "err", err.Error())
		_ = s.setState(ctx, t.ID, "TASK_STATE_FAILED")
		writeErr(w, http.StatusServiceUnavailable, "UNAVAILABLE", "UNAVAILABLE", "unavailable")
		return
	}
	httpx.WriteJSON(w, http.StatusOK, map[string]any{"task": t.wire()})
}

func (s *Server) get(w http.ResponseWriter, r *http.Request) {
	if may, err := s.allowed(r.Context(), "run.read"); err != nil || !may {
		notFound(w) // a caller without read rights learns nothing either
		return
	}
	t, err := s.lookup(r.Context(), r.PathValue("id"))
	if err != nil {
		notFound(w)
		return
	}
	httpx.WriteJSON(w, http.StatusOK, t.wire())
}

func (s *Server) cancel(w http.ResponseWriter, r *http.Request) {
	ctx := r.Context()
	id, ok := strings.CutSuffix(r.PathValue("op"), ":cancel")
	if may, err := s.allowed(ctx, "run.start"); !ok || err != nil || !may {
		notFound(w)
		return
	}
	t, err := s.lookup(ctx, id)
	if err != nil {
		notFound(w)
		return
	}
	if terminal(t.State) {
		writeErr(w, http.StatusConflict, "FAILED_PRECONDITION", "TASK_NOT_CANCELABLE", "task is not cancelable")
		return
	}
	if err := s.Audit.Record(ctx, audit.Event{Type: "a2a.task.cancel", Payload: map[string]any{"task_id": t.ID}}); err != nil {
		writeErr(w, http.StatusServiceUnavailable, "UNAVAILABLE", "UNAVAILABLE", "unavailable")
		return
	}
	if err := s.Runs.Cancel(ctx, t.ID); err != nil && !errors.Is(err, context.Canceled) {
		s.log().Warn("run cancel failed", "task", t.ID, "err", err.Error())
	}
	if err := s.setState(ctx, t.ID, "TASK_STATE_CANCELED"); err != nil {
		writeErr(w, http.StatusServiceUnavailable, "UNAVAILABLE", "UNAVAILABLE", "unavailable")
		return
	}
	t.State = "TASK_STATE_CANCELED"
	httpx.WriteJSON(w, http.StatusOK, t.wire())
}
