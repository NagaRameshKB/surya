// Package hitl stores human-in-the-loop approvals for gated tool calls. An approval is bound
// to (tool, sha256 of canonical arguments, requester), decided by a different person through
// the hitl.decide policy (MFA in prod), consumed at most once and expires. Every transition
// is audited before it is written (invariant 7). (M3)
package hitl

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"time"

	"github.com/jackc/pgx/v5"

	"github.com/NagaRameshKB/surya/internal/audit"
	"github.com/NagaRameshKB/surya/internal/authz"
	"github.com/NagaRameshKB/surya/internal/tenancy"
)

// Errors.
var (
	ErrNotFound    = errors.New("hitl: approval not found")
	ErrNotApproved = errors.New("hitl: no approved, unconsumed approval matches this call")
	ErrDecided     = errors.New("hitl: approval already decided")
	ErrExpired     = errors.New("hitl: approval expired")
	ErrForbidden   = errors.New("hitl: decision not permitted")
	ErrTooLarge    = errors.New("hitl: arguments too large to review")
)

// DefaultTTL is how long a pending approval stays open.
const DefaultTTL = 24 * time.Hour

// Authorizer is satisfied by *authz.Authorizer.
type Authorizer interface {
	Decide(ctx context.Context, action string, res authz.Resource) (authz.Decision, error)
}

// Approval is one approval record.
type Approval struct {
	ID          string    `json:"id"`
	Server      string    `json:"server"`
	Tool        string    `json:"tool"`
	ArgsSHA256  string    `json:"args_sha256"`
	RequestedBy string    `json:"requested_by"`
	RunID       string    `json:"run_id,omitempty"`
	Agent       string    `json:"agent,omitempty"`       // whose call it is, "" for a person's own
	LaunchedBy  string    `json:"launched_by,omitempty"` // who launched the run, if that is not requested_by
	Status      string    `json:"status"`
	DecidedBy   string    `json:"decided_by,omitempty"`
	DecidedACR  string    `json:"decided_acr,omitempty"`
	Reason      string    `json:"reason,omitempty"`
	CreatedAt   time.Time `json:"created_at"`
	ExpiresAt   time.Time `json:"expires_at"`
	// Args are the arguments as the caller may see them: exact for a principal allowed
	// hitl.decide, redacted for anyone else (display only; the digest binds).
	Args json.RawMessage `json:"args"`
	// ArgsRedacted says Args is the redacted preview, not the exact arguments.
	ArgsRedacted bool `json:"args_redacted"`
	full         string
}

// Store persists approvals under RLS.
type Store struct {
	DB    tenancy.Beginner
	Authz Authorizer
	TTL   time.Duration
	Now   func() time.Time
	// OnDecision, if set, is called after a decision on an approval that names a run is
	// committed (the orchestrator signals the waiting workflow). Errors are the callee's.
	OnDecision func(ctx context.Context, a Approval)
	// Operators returns the operators in the reviewed record of an agent, none if it has no
	// record (agents.Registry.Operators). Without it no call of an agent can be decided.
	Operators func(ctx context.Context, tx pgx.Tx, agent string) ([]string, error)
}

func (s *Store) now() time.Time {
	if s.Now != nil {
		return s.Now()
	}
	return time.Now()
}

// Request opens a pending approval for a gated call. runID, when set, names the agent run
// that waits for the decision; args are the canonical arguments, kept redacted for display.
// A repeat of a call that already waits for a decision (same server, tool, argument digest,
// requester, agent and run) gets the open approval's id instead of a second inbox entry (G2 of
// docs/design/client-adapters.md): a client that re-runs a step after a pause must not
// flood reviewers. The transaction-scoped advisory lock makes this race-free.
func (s *Store) Request(ctx context.Context, server, tool, argsSHA, requestedBy, runID string, args []byte) (string, error) {
	full, err := reviewArgs(args)
	if err != nil {
		return "", err
	}
	ttl := s.TTL
	if ttl <= 0 {
		ttl = DefaultTTL
	}
	id, agent := "", tenancy.AgentFrom(ctx)
	err = tenancy.WithTx(ctx, s.DB, func(tx pgx.Tx) error {
		p, _ := tenancy.From(ctx)
		key := p.TenantID + "|" + p.EnvironmentID + "|" + server + "|" + tool + "|" + argsSHA + "|" + requestedBy + "|" + runID + "|" + agent
		if _, err := tx.Exec(ctx, `SELECT pg_advisory_xact_lock(hashtextextended($1, 0))`, key); err != nil {
			return err
		}
		err := tx.QueryRow(ctx, `SELECT id::text FROM surya.hitl_approvals WHERE status = 'pending' AND expires_at > $1
			AND server = $2 AND tool = $3 AND args_sha256 = $4 AND requested_by = $5 AND coalesce(run_id, '') = $6
			AND args IS NOT DISTINCT FROM $7 AND agent = $8 ORDER BY created_at LIMIT 1`,
			s.now(), server, tool, argsSHA, requestedBy, runID, full, agent).Scan(&id)
		if err == nil {
			return nil // already waiting for a reviewer
		}
		if !errors.Is(err, pgx.ErrNoRows) {
			return err
		}
		var launchedBy string
		if err := tx.QueryRow(ctx, `SELECT gen_random_uuid()::text, coalesce((SELECT launched_by FROM surya.agent_runs WHERE id = $1), '')`,
			runID).Scan(&id, &launchedBy); err != nil {
			return err
		}
		if _, err := audit.Append(ctx, tx, audit.Event{Type: "hitl.requested", Payload: map[string]any{
			"approval_id": id, "server": server, "tool": tool, "args_sha256": argsSHA, "requested_by": requestedBy,
			"run_id": runID, "agent": agent, "launched_by": launchedBy,
		}}); err != nil {
			return err
		}
		_, err = tx.Exec(ctx, `INSERT INTO surya.hitl_approvals (tenant_id, environment_id, id, server, tool,
			args_sha256, requested_by, run_id, expires_at, args_preview, args, agent, launched_by)
			VALUES ($1, $2, $3, $4, $5, $6, $7, NULLIF($8, ''), $9, $10, $11, $12, $13)`,
			p.TenantID, p.EnvironmentID, id, server, tool, argsSHA, requestedBy, runID, s.now().Add(ttl), Preview(args), full, agent, launchedBy)
		return err
	})
	return id, err
}

const cols = `id::text, server, tool, args_sha256, requested_by, coalesce(run_id, ''), agent, launched_by, status, coalesce(decided_by, ''),
	coalesce(decided_acr, ''), coalesce(reason, ''), created_at, expires_at, args_preview, coalesce(args, '') FROM surya.hitl_approvals`

func scan(row pgx.Row) (Approval, error) {
	var a Approval
	var args string
	err := row.Scan(&a.ID, &a.Server, &a.Tool, &a.ArgsSHA256, &a.RequestedBy, &a.RunID, &a.Agent, &a.LaunchedBy, &a.Status, &a.DecidedBy,
		&a.DecidedACR, &a.Reason, &a.CreatedAt, &a.ExpiresAt, &args, &a.full)
	a.Args, a.ArgsRedacted = json.RawMessage(args), true
	if errors.Is(err, pgx.ErrNoRows) {
		return a, ErrNotFound
	}
	return a, err
}

// Get returns one approval in the caller's environment. Malformed ids are not found.
func (s *Store) Get(ctx context.Context, id string) (Approval, error) {
	var a Approval
	if err := s.canRead(ctx); err != nil {
		return a, err
	}
	err := tenancy.WithTx(ctx, s.DB, func(tx pgx.Tx) error {
		var err error
		a, err = scan(tx.QueryRow(ctx, `SELECT `+cols+` WHERE id::text = $1`, id))
		return err
	})
	if err != nil {
		return a, err
	}
	one := []Approval{a}
	s.reveal(ctx, one)
	return one[0], nil
}

// Pending lists open, unexpired approvals, oldest first.
func (s *Store) Pending(ctx context.Context) ([]Approval, error) {
	out := []Approval{}
	if err := s.canRead(ctx); err != nil {
		return out, err
	}
	err := tenancy.WithTx(ctx, s.DB, func(tx pgx.Tx) error {
		rows, err := tx.Query(ctx, `SELECT `+cols+` WHERE status = 'pending' AND expires_at > $1
			ORDER BY created_at, id LIMIT 200`, s.now())
		if err != nil {
			return err
		}
		defer rows.Close()
		for rows.Next() {
			a, err := scan(rows)
			if err != nil {
				return err
			}
			out = append(out, a)
		}
		return rows.Err()
	})
	if err == nil {
		s.reveal(ctx, out)
	}
	return out, err
}

// Decide records a reviewer's decision. The policy rejects self-approval, the person
// who launched the run, the operators of the agent and, in prod, reviewers without MFA. The audit record carries the reviewer, their acr and the digest.
func (s *Store) Decide(ctx context.Context, id string, approve bool, reason string) (Approval, error) {
	p, err := tenancy.From(ctx)
	if err != nil {
		return Approval{}, errors.Join(ErrForbidden, err)
	}
	var a Approval
	err = tenancy.WithTx(ctx, s.DB, func(tx pgx.Tx) error {
		a, err = scan(tx.QueryRow(ctx, `SELECT `+cols+` WHERE id::text = $1 FOR UPDATE`, id))
		if err != nil {
			return err
		}
		if a.Status != "pending" {
			return ErrDecided
		}
		if !s.now().Before(a.ExpiresAt) {
			return ErrExpired
		}
		ops, err := s.operators(ctx, tx, a.Agent)
		if err != nil {
			return err
		}
		d, err := s.Authz.Decide(ctx, "hitl.decide", authz.Resource{
			TenantID:      p.TenantID,
			EnvironmentID: p.EnvironmentID, EnvKind: p.EnvKind, RequestedBy: a.RequestedBy,
			LaunchedBy: a.LaunchedBy, Operators: ops,
		})
		if err != nil || !d.Allow {
			return fmt.Errorf("%w: %v", ErrForbidden, d.Reasons)
		}
		a.Status, a.DecidedBy, a.DecidedACR, a.Reason = "rejected", p.Subject, p.ACR, reason
		if approve {
			a.Status = "approved"
		}
		if _, err := audit.Append(ctx, tx, audit.Event{Type: "hitl.decision", Payload: map[string]any{
			"approval_id": a.ID, "tool": a.Tool, "args_sha256": a.ArgsSHA256, "requested_by": a.RequestedBy,
			"agent": a.Agent, "launched_by": a.LaunchedBy, "decision": a.Status, "reviewer": p.Subject, "acr": p.ACR, "reason": reason,
		}}); err != nil {
			return err
		}
		_, err = tx.Exec(ctx, `UPDATE surya.hitl_approvals SET status = $2, decided_by = $3,
			decided_acr = $4, reason = $5, decided_at = $6 WHERE id::text = $1`,
			a.ID, a.Status, p.Subject, p.ACR, reason, s.now())
		return err
	})
	if errors.Is(err, ErrExpired) {
		s.expire(ctx, id)
	}
	if err == nil && a.RunID != "" && s.OnDecision != nil {
		s.OnDecision(ctx, a)
	}
	return a, err
}

// operators are the people who may not decide a call of agent: those its record lists now.
func (s *Store) operators(ctx context.Context, tx pgx.Tx, agent string) ([]string, error) {
	switch {
	case agent == "":
		return nil, nil
	case s.Operators == nil:
		return nil, fmt.Errorf("%w: the agent's operators are unknown", ErrForbidden)
	}
	return s.Operators(ctx, tx, agent)
}

// expire marks a stale pending approval expired (best effort; it is unusable either way).
func (s *Store) expire(ctx context.Context, id string) {
	_ = tenancy.WithTx(ctx, s.DB, func(tx pgx.Tx) error {
		_, err := tx.Exec(ctx, `UPDATE surya.hitl_approvals SET status = 'expired'
			WHERE id::text = $1 AND status = 'pending'`, id)
		return err
	})
}

// Consume atomically spends an approved approval for exactly this call. It is the only way
// a gated call proceeds, and it can succeed once.
func (s *Store) Consume(ctx context.Context, id, tool, argsSHA, requestedBy string) error {
	return tenancy.WithTx(ctx, s.DB, func(tx pgx.Tx) error {
		a, err := scan(tx.QueryRow(ctx, `SELECT `+cols+` WHERE id::text = $1 FOR UPDATE`, id))
		if err != nil {
			return ErrNotApproved
		}
		if a.Status != "approved" || a.Tool != tool || a.ArgsSHA256 != argsSHA ||
			a.RequestedBy != requestedBy || !s.now().Before(a.ExpiresAt) {
			return ErrNotApproved
		}
		if _, err := audit.Append(ctx, tx, audit.Event{Type: "hitl.consumed", Payload: map[string]any{
			"approval_id": a.ID, "tool": tool, "args_sha256": argsSHA, "approved_by": a.DecidedBy,
		}}); err != nil {
			return err
		}
		_, err = tx.Exec(ctx, `UPDATE surya.hitl_approvals SET status = 'consumed' WHERE id::text = $1`, id)
		return err
	})
}
