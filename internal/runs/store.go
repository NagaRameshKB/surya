// Package runs keeps client runs: agent runs that an agent outside the orchestrator (the
// Python SDK, a LangGraph adapter) registers through surya-agentgw, so that run-scoped
// halts, budgets and approvals reach it (docs/design/client-adapters.md, G1). A client run is
// a row of surya.agent_runs with kind 'client', owned by the subject that registered it.
// Both gateways accept a run id only through Check.
package runs

import (
	"context"
	"errors"
	"fmt"
	"regexp"
	"sync"
	"time"

	"github.com/jackc/pgx/v5"

	suryav1 "github.com/NagaRameshKB/surya/gen/go/surya/v1"
	"github.com/NagaRameshKB/surya/internal/audit"
	"github.com/NagaRameshKB/surya/internal/authz"
	"github.com/NagaRameshKB/surya/internal/tenancy"
)

// Run states, as the orchestrator and the console name them.
const (
	StateWorking   = "TASK_STATE_WORKING"
	StateCompleted = "TASK_STATE_COMPLETED"
	StateFailed    = "TASK_STATE_FAILED"
)

// KindClient marks a run registered by a client.
const KindClient = "client"

// CacheTTL bounds how long a replica trusts a positive Check without reading the row again.
// Halts never wait for it: the kill switch is checked separately, on NATS.
const CacheTTL = 30 * time.Second

// Errors. Unknown runs, other subjects' runs and finished runs are all ErrNotFound, so a
// caller cannot learn which run ids exist.
var (
	ErrNotFound    = errors.New("runs: no such run")
	ErrForbidden   = errors.New("runs: not permitted")
	ErrBadRequest  = errors.New("runs: invalid request")
	ErrUnavailable = errors.New("runs: unavailable")
	ErrHalted      = errors.New("runs: halted by the kill switch")
	ErrThrottled   = errors.New("runs: refused by the platform governor")
)

var (
	agentRE = regexp.MustCompile(`^[A-Za-z0-9._:-]{1,128}$`)
	uuidRE  = regexp.MustCompile(`^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$`)
)

// maxVersion bounds the version a client states (an image digest or a commit).
const maxVersion = 256

// Authorizer is satisfied by *authz.Authorizer.
type Authorizer interface {
	Decide(ctx context.Context, action string, res authz.Resource) (authz.Decision, error)
}

// Halter is satisfied by *killswitch.State.
type Halter interface {
	Halted(ctx context.Context) error
}

// Governor is satisfied by *governor.Bus.
type Governor interface {
	Check(ctx context.Context, kind suryav1.TelemetryKind, agent, tool, argsSHA string, chain []string) error
}

// Run is a registered client run.
type Run struct {
	ID        string    `json:"run_id"`
	Agent     string    `json:"agent"`
	State     string    `json:"state"`
	StartedAt time.Time `json:"started_at"`
}

// Store registers, checks and finishes client runs under RLS.
type Store struct {
	DB    tenancy.Beginner
	Authz Authorizer
	Now   func() time.Time
	// Halt and Governor admit new runs; a store without them only checks existing ones.
	Halt     Halter
	Governor Governor
	// Verify checks a launcher's access token like any login (*authn.Verifier).
	Verify func(ctx context.Context, raw string) (tenancy.Principal, error)
	// Watch follows the runs of external agents; nil in a store that starts none.
	Watch Watcher

	mu   sync.Mutex
	seen map[string]time.Time // scope|subject|run -> trusted until
}

func (s *Store) now() time.Time {
	if s.Now != nil {
		return s.Now()
	}
	return time.Now()
}

// Register starts a client run for the caller. A registered agent's name comes from its login:
// agent may then be empty, and the policy refuses any other name, and any version but the
// reviewed one where registration is required; there it must also say who launched it. The audit record is appended in the same
// transaction, before the row exists (invariant 7).
func (s *Store) Register(ctx context.Context, agent, version string, l Launch) (Run, error) {
	p, err := tenancy.From(ctx)
	if err != nil {
		return Run{}, errors.Join(ErrForbidden, err)
	}
	if agent != "" && !agentRE.MatchString(agent) {
		return Run{}, fmt.Errorf("%w: agent must match %s", ErrBadRequest, agentRE)
	}
	if len(version) > maxVersion {
		return Run{}, fmt.Errorf("%w: version is at most %d bytes", ErrBadRequest, maxVersion)
	}
	if len(l.Goal) > maxGoal {
		return Run{}, fmt.Errorf("%w: goal is at most %d bytes", ErrBadRequest, maxGoal)
	}
	if s.Halt == nil || s.Governor == nil {
		return Run{}, fmt.Errorf("%w: no kill switch or governor", ErrUnavailable)
	}
	d, err := s.Authz.Decide(ctx, "run.register", authz.Resource{
		TenantID: p.TenantID, EnvironmentID: p.EnvironmentID, EnvKind: p.EnvKind, Agent: agent, Version: version,
	})
	if err != nil {
		return Run{}, errors.Join(ErrUnavailable, err)
	}
	if !d.Allow {
		return Run{}, fmt.Errorf("%w: %v", ErrForbidden, d.Reasons)
	}
	if d.Agent.Name != "" {
		agent = d.Agent.Name
	}
	if agent == "" {
		return Run{}, fmt.Errorf("%w: agent is required", ErrBadRequest)
	}
	if l.Ticket != "" && !d.Agent.Enforced() {
		return Run{}, fmt.Errorf("%w: only a registered agent is evaluated, where registration is required", ErrForbidden)
	}
	launchedBy, err := s.launcher(ctx, p, l, d.Agent.Enforced())
	if err != nil {
		return Run{}, err
	}
	if err := s.Halt.Halted(tenancy.WithAgent(ctx, agent)); err != nil {
		return Run{}, errors.Join(ErrHalted, err)
	}
	if err := s.Governor.Check(ctx, suryav1.TelemetryKind_TELEMETRY_KIND_RUN_START, agent, "", "", nil); err != nil {
		return Run{}, errors.Join(ErrThrottled, err)
	}
	r := Run{Agent: agent, State: StateWorking, StartedAt: s.now().UTC()}
	err = tenancy.WithTx(ctx, s.DB, func(tx pgx.Tx) error {
		if err := tx.QueryRow(ctx, `SELECT gen_random_uuid()::text`).Scan(&r.ID); err != nil {
			return err
		}
		if _, err := audit.Append(ctx, tx, audit.Event{Type: "run.register", Payload: map[string]any{
			"run_id": r.ID, "agent": agent, "kind": KindClient, "version": version,
			"launch": l.Mode, "launched_by": launchedBy, "ticket": l.Ticket,
		}}); err != nil {
			return err
		}
		if l.Ticket != "" {
			if err := s.claimTicket(ctx, tx, l.Ticket, agent, r.ID); err != nil {
				return err
			}
		}
		_, err := tx.Exec(ctx, `INSERT INTO surya.agent_runs (tenant_id, environment_id, id, agent,
			requested_by, state, kind, started_at, updated_at, launched_by)
			VALUES ($1, $2, $3, $4, $5, $6, $7, $8, $8, NULLIF($9, ''))`,
			p.TenantID, p.EnvironmentID, r.ID, agent, p.Subject, r.State, KindClient, r.StartedAt, launchedBy)
		return err
	})
	switch {
	case errors.Is(err, ErrForbidden):
		return Run{}, err
	case err != nil:
		return Run{}, errors.Join(ErrUnavailable, err)
	}
	if s.Watch != nil && l.Ticket == "" { // an evaluation run is graded, not supervised
		if err := s.Watch.Started(tenancy.WithRun(ctx, r.ID), d.Agent, l.Goal); err != nil {
			return Run{}, errors.Join(ErrUnavailable, err, s.End(ctx, agent, r.ID, "the run could not be supervised"))
		}
	}
	return r, nil
}

// Check returns nil only if id names a working client run of the caller in the caller's
// tenant and environment. Any doubt is a refusal (fail closed).
func (s *Store) Check(ctx context.Context, id string) error {
	p, err := tenancy.From(ctx)
	if err != nil {
		return errors.Join(ErrForbidden, err)
	}
	if !uuidRE.MatchString(id) {
		return ErrNotFound
	}
	key := p.TenantID + "|" + p.EnvironmentID + "|" + p.Subject + "|" + id
	if s.cached(key) {
		return nil
	}
	err = tenancy.WithTx(ctx, s.DB, func(tx pgx.Tx) error {
		var n int
		err := tx.QueryRow(ctx, `SELECT count(*) FROM surya.agent_runs WHERE id = $1 AND kind = $2
			AND requested_by = $3 AND state = $4`, id, KindClient, p.Subject, StateWorking).Scan(&n)
		if err == nil && n != 1 {
			return ErrNotFound
		}
		return err
	})
	switch {
	case errors.Is(err, ErrNotFound):
		return err
	case err != nil:
		return errors.Join(ErrUnavailable, err)
	}
	s.remember(key)
	return nil
}

// Finish ends the caller's working client run as completed or failed.
func (s *Store) Finish(ctx context.Context, id string, failed bool) error {
	p, err := tenancy.From(ctx)
	if err != nil {
		return errors.Join(ErrForbidden, err)
	}
	if !uuidRE.MatchString(id) {
		return ErrNotFound
	}
	state := StateCompleted
	if failed {
		state = StateFailed
	}
	var agent string
	err = tenancy.WithTx(ctx, s.DB, func(tx pgx.Tx) error {
		err := tx.QueryRow(ctx, `SELECT agent FROM surya.agent_runs WHERE id = $1 AND kind = $2
			AND requested_by = $3 AND state = $4 FOR UPDATE`, id, KindClient, p.Subject, StateWorking).Scan(&agent)
		if errors.Is(err, pgx.ErrNoRows) {
			return ErrNotFound
		}
		if err != nil {
			return err
		}
		if _, err := audit.Append(ctx, tx, audit.Event{Type: "run.finish", Payload: map[string]any{
			"run_id": id, "agent": agent, "state": state,
		}}); err != nil {
			return err
		}
		_, err = tx.Exec(ctx, `UPDATE surya.agent_runs SET state = $2, updated_at = $3, finished_at = $3
			WHERE id = $1`, id, state, s.now().UTC())
		return err
	})
	s.forget(p.TenantID + "|" + p.EnvironmentID + "|" + p.Subject + "|" + id)
	switch {
	case errors.Is(err, ErrNotFound):
		return err
	case err != nil:
		return errors.Join(ErrUnavailable, err)
	}
	if s.Watch != nil {
		s.Watch.Finished(ctx, agent, id, state)
	}
	return nil
}

func (s *Store) cached(key string) bool {
	s.mu.Lock()
	defer s.mu.Unlock()
	until, ok := s.seen[key]
	if ok && s.now().After(until) {
		delete(s.seen, key)
		return false
	}
	return ok
}

// maxCached bounds the positive cache; when full it is dropped and rebuilt from the database.
const maxCached = 10000

func (s *Store) remember(key string) {
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.seen == nil || len(s.seen) >= maxCached {
		s.seen = map[string]time.Time{}
	}
	s.seen[key] = s.now().Add(CacheTTL)
}

func (s *Store) forget(key string) {
	s.mu.Lock()
	defer s.mu.Unlock()
	delete(s.seen, key)
}
