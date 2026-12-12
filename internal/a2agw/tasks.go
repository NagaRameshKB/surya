package a2agw

import (
	"context"
	"time"

	"github.com/jackc/pgx/v5"

	"github.com/NagaRameshKB/surya/internal/audit"
	"github.com/NagaRameshKB/surya/internal/registry/signing"
	"github.com/NagaRameshKB/surya/internal/tenancy"
)

type task struct {
	ID, ContextID, State, Answer string
	Updated                      time.Time
}

func terminal(state string) bool {
	switch state {
	case "TASK_STATE_COMPLETED", "TASK_STATE_FAILED", "TASK_STATE_CANCELED", "TASK_STATE_REJECTED":
		return true
	}
	return false
}

// wire renders the A2A v1.0 Task (ProtoJSON names). The answer is the agent's output.
func (t task) wire() map[string]any {
	out := map[string]any{
		"id": t.ID, "contextId": t.ContextID,
		"status": map[string]any{"state": t.State, "timestamp": t.Updated.UTC().Format(time.RFC3339Nano)},
	}
	if t.Answer != "" {
		out["artifacts"] = []any{map[string]any{
			"artifactId": t.ID + "-answer", "name": "answer",
			"parts": []any{map[string]any{"text": t.Answer, "mediaType": "text/plain"}},
		}}
	}
	return out
}

// create inserts the task and audits it in one transaction, before the run starts.
func (s *Server) create(ctx context.Context, p tenancy.Principal, goal string) (task, error) {
	var t task
	err := tenancy.WithTx(ctx, s.DB, func(tx pgx.Tx) error {
		if err := tx.QueryRow(ctx, `INSERT INTO surya.a2a_tasks (tenant_id, environment_id, agent, requested_by, state)
			VALUES ($1, $2, $3, $4, 'TASK_STATE_SUBMITTED') RETURNING id::text, context_id::text, state, updated_at`,
			p.TenantID, p.EnvironmentID, s.Agent, p.Subject).Scan(&t.ID, &t.ContextID, &t.State, &t.Updated); err != nil {
			return err
		}
		_, err := audit.Append(ctx, tx, audit.Event{Type: "a2a.task.created", Payload: map[string]any{
			"task_id": t.ID, "agent": s.Agent, "goal_sha256": signing.Digest([]byte(goal)), "input_trust": "a2a_peer",
		}})
		return err
	})
	return t, err
}

// lookup returns a task only to the principal that created it, within RLS scope.
func (s *Server) lookup(ctx context.Context, id string) (task, error) {
	p, err := tenancy.From(ctx)
	if err != nil {
		return task{}, err
	}
	var t task
	err = tenancy.WithTx(ctx, s.DB, func(tx pgx.Tx) error {
		return tx.QueryRow(ctx, `SELECT id::text, context_id::text, state, coalesce(answer, ''), updated_at
			FROM surya.a2a_tasks WHERE id::text = $1 AND requested_by = $2`, id, p.Subject).
			Scan(&t.ID, &t.ContextID, &t.State, &t.Answer, &t.Updated)
	})
	return t, err
}

func (s *Server) setState(ctx context.Context, id, state string) error {
	bg := context.WithoutCancel(ctx)
	return tenancy.WithTx(bg, s.DB, func(tx pgx.Tx) error {
		_, err := tx.Exec(bg, `UPDATE surya.a2a_tasks SET state = $2, updated_at = now() WHERE id::text = $1
			AND state NOT IN ('TASK_STATE_COMPLETED', 'TASK_STATE_FAILED', 'TASK_STATE_CANCELED', 'TASK_STATE_REJECTED')`,
			id, state)
		return err
	})
}
