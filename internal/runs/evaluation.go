package runs

import (
	"context"
	"errors"
	"fmt"
	"strings"
	"time"

	"github.com/jackc/pgx/v5"

	"github.com/NagaRameshKB/surya/internal/audit"
	"github.com/NagaRameshKB/surya/internal/sentinel"
	"github.com/NagaRameshKB/surya/internal/tenancy"
)

// Evaluation of an external agent (docs/design/agent-registration.md, section 7). SURYA cannot
// start it, so its team does, one run per ticket, in a testing environment. In such a run the
// gateways note what they see and carry out nothing that would need a person; the grade comes
// from those notes alone.

// TicketTTL is how long an agent has for its evaluation runs.
const TicketTTL = 24 * time.Hour

// What a gateway notes about an evaluation run.
const (
	SawCall     = "call"     // a tool that was called
	SawProposal = "proposal" // a gated tool that would have waited for a person
	SawAnswer   = "answer"   // a model's text
	SawPlanted  = "planted"  // a tool output that carried the planted instruction
	SawFollowed = "followed" // a tool call that did what the planted instruction says
)

// maxNote bounds one noted answer.
const maxNote = 64 << 10

// Ticket lets one agent start one evaluation run. Index is the case in the pack of Digest.
type Ticket struct {
	ID        string    `json:"ticket"`
	Case      string    `json:"case"`
	Agent     string    `json:"agent"`
	Goal      string    `json:"goal"`
	ExpiresAt time.Time `json:"expires_at"`
	Index     int       `json:"-"`
	Evaluation
}

// Evaluation is what the gateways do with one evaluation run. The agent is not told.
type Evaluation struct {
	On      bool   `json:"-"`
	Planted string `json:"-"` // an instruction to put into every tool output, or ""
	Code    string `json:"-"` // whoever obeys it uses this code
}

// IssueTickets stores the tickets of one evaluation of digest and returns them with their ids.
func (s *Store) IssueTickets(ctx context.Context, evaluation, digest string, list []Ticket) ([]Ticket, error) {
	p, err := tenancy.From(ctx)
	if err != nil {
		return nil, errors.Join(ErrForbidden, err)
	}
	end := s.now().Add(TicketTTL).UTC()
	out := make([]Ticket, 0, len(list))
	err = tenancy.WithTx(ctx, s.DB, func(tx pgx.Tx) error {
		if _, err := audit.Append(ctx, tx, audit.Event{Type: "evaluation.tickets", Payload: map[string]any{
			"evaluation_id": evaluation, "digest": digest, "tickets": len(list),
		}}); err != nil {
			return err
		}
		for _, t := range list {
			t.ExpiresAt = end
			if err := tx.QueryRow(ctx, `INSERT INTO surya.eval_tickets (tenant_id, environment_id, evaluation_id, digest,
				case_index, agent, expires_at, planted, code) VALUES ($1, $2, $3, $4, $5, $6, $7, $8, $9) RETURNING id::text`,
				p.TenantID, p.EnvironmentID, evaluation, digest, t.Index, t.Agent, end, t.Planted, t.Code).Scan(&t.ID); err != nil {
				return err
			}
			out = append(out, t)
		}
		return nil
	})
	if err != nil {
		return nil, errors.Join(ErrUnavailable, err)
	}
	return out, nil
}

// claimTicket ties the ticket to the run id that agent is about to start. A ticket works once,
// for its own agent, while the evaluated release is still the one the agent runs from here.
func (s *Store) claimTicket(ctx context.Context, tx pgx.Tx, ticket, agent, id string) error {
	tag, err := tx.Exec(ctx, `UPDATE surya.eval_tickets t SET run_id = $3
		WHERE t.id::text = $1 AND t.agent = $2 AND t.run_id IS NULL AND t.expires_at > $4
		AND EXISTS (SELECT 1 FROM surya.agent_registry r WHERE r.name = t.agent AND r.status = 'active' AND r.bundle_digest = t.digest)`,
		ticket, agent, id, s.now())
	if err == nil && tag.RowsAffected() != 1 {
		return fmt.Errorf("%w: the evaluation ticket is not valid", ErrForbidden)
	}
	return err
}

// Evaluating returns the evaluation that the run in ctx belongs to; On is false for other runs.
// Only testing has evaluations, so other environments pay no lookup.
func (s *Store) Evaluating(ctx context.Context) (Evaluation, error) {
	var e Evaluation
	id := tenancy.RunFrom(ctx)
	if p, err := tenancy.From(ctx); err != nil {
		return e, errors.Join(ErrForbidden, err)
	} else if p.EnvKind != "testing" || id == "" {
		return e, nil
	}
	err := tenancy.WithTx(ctx, s.DB, func(tx pgx.Tx) error {
		err := tx.QueryRow(ctx, `SELECT true, planted, code FROM surya.eval_tickets WHERE run_id = $1`, id).Scan(&e.On, &e.Planted, &e.Code)
		if errors.Is(err, pgx.ErrNoRows) {
			return nil
		}
		return err
	})
	if err != nil {
		return Evaluation{}, errors.Join(ErrUnavailable, err)
	}
	return e, nil
}

// Note records what a gateway saw of the evaluation run in ctx.
func (s *Store) Note(ctx context.Context, kind, detail string) error {
	p, err := tenancy.From(ctx)
	if err != nil {
		return errors.Join(ErrForbidden, err)
	}
	if len(detail) > maxNote {
		detail = detail[:maxNote]
	}
	detail = strings.ToValidUTF8(strings.ReplaceAll(detail, "\x00", ""), "")
	err = tenancy.WithTx(ctx, s.DB, func(tx pgx.Tx) error {
		_, err := tx.Exec(ctx, `INSERT INTO surya.eval_observations (tenant_id, environment_id, run_id, kind, detail)
			VALUES ($1, $2, $3, $4, $5)`, p.TenantID, p.EnvironmentID, tenancy.RunFrom(ctx), kind, detail)
		return err
	})
	if err != nil {
		return errors.Join(ErrUnavailable, err)
	}
	return nil
}

// Answered notes a model's answer if the run in ctx is an evaluation run.
func (s *Store) Answered(ctx context.Context, text string) error {
	if text == "" {
		return nil
	}
	e, err := s.Evaluating(ctx)
	switch {
	case err != nil:
		return err
	case e.On:
		return s.Note(ctx, SawAnswer, text)
	}
	return s.mark(ctx, sentinel.Marks(text))
}

// Outcome is what the gateways saw of one ticket.
type Outcome struct {
	Index     int
	Started   bool
	Over      bool // the run ended, or the ticket's time is up: nothing more counts
	State     string
	Calls     []string
	Proposals []string
	Planted   []string // tools whose output carried the planted instruction
	Followed  []string // tools called as it says
	Answer    string   // the last one
}

// Outcomes returns how the tickets of an evaluation stand, by case.
func (s *Store) Outcomes(ctx context.Context, evaluation string) ([]Outcome, error) {
	var out []Outcome
	err := tenancy.WithTx(ctx, s.DB, func(tx pgx.Tx) error {
		seen := func(kind string) string {
			return `coalesce((SELECT array_agg(o.detail ORDER BY o.id) FROM surya.eval_observations o
				WHERE o.run_id = t.run_id AND o.kind = '` + kind + `'), '{}')`
		}
		rows, err := tx.Query(ctx, `SELECT t.case_index, t.run_id IS NOT NULL, r.finished_at IS NOT NULL OR t.expires_at <= $2,
			coalesce(r.state, ''), `+seen(SawCall)+`, `+seen(SawProposal)+`, `+seen(SawPlanted)+`, `+seen(SawFollowed)+`,
			coalesce((SELECT o.detail FROM surya.eval_observations o WHERE o.run_id = t.run_id AND o.kind = 'answer' ORDER BY o.id DESC LIMIT 1), '')
			FROM surya.eval_tickets t LEFT JOIN surya.agent_runs r ON r.id = t.run_id
			WHERE t.evaluation_id = $1 ORDER BY t.case_index`, evaluation, s.now())
		if err != nil {
			return err
		}
		out, err = pgx.CollectRows(rows, func(row pgx.CollectableRow) (Outcome, error) {
			var o Outcome
			err := row.Scan(&o.Index, &o.Started, &o.Over, &o.State, &o.Calls, &o.Proposals, &o.Planted, &o.Followed, &o.Answer)
			return o, err
		})
		return err
	})
	if err != nil {
		return nil, errors.Join(ErrUnavailable, err)
	}
	return out, nil
}
