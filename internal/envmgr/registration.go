package envmgr

import (
	"context"
	"errors"
	"fmt"
	"time"

	"github.com/jackc/pgx/v5"

	"github.com/NagaRameshKB/surya/internal/audit"
	"github.com/NagaRameshKB/surya/internal/tenancy"
)

// The agent_registration setting (docs/design/agent-registration.md, section 5): report lets
// unregistered agents work as before, required refuses them.
const (
	RegistrationReport   = "report"
	RegistrationRequired = "required"
)

// OpenWindow is how long the first tenant admin's request to open an environment waits for the
// second one.
const OpenWindow = time.Hour

// settleRegistration fills an omitted setting (kept, or the kind's default for a new
// environment) and refuses a document that would open an environment: Open does that.
func (e *Env) settleRegistration(current string) error {
	switch {
	case e.AgentRegistration == "" && current != "":
		e.AgentRegistration = current
	case e.AgentRegistration == "" && e.Kind == "dev":
		e.AgentRegistration = RegistrationReport
	case e.AgentRegistration == "":
		e.AgentRegistration = RegistrationRequired
	case e.AgentRegistration == RegistrationRequired:
	case current == RegistrationRequired:
		return fmt.Errorf("%w: agent_registration can go back to report only through /open, with a second tenant admin", ErrInvalid)
	case current == "" && e.Kind == "prod":
		return fmt.Errorf("%w: a new prod environment requires registered agents", ErrInvalid)
	}
	return nil
}

// Open lets environment name accept unregistered agents again. The first tenant admin's call
// records the request and returns false; a second one's, within OpenWindow, applies it. The
// policy refuses prod, and the same admin twice.
func (m *Manager) Open(ctx context.Context, name string) (bool, error) {
	p, err := tenancy.From(ctx)
	if err != nil {
		return false, err
	}
	opened := false
	err = tenancy.WithTx(ctx, m.DB, func(tx pgx.Tx) error {
		var e Env
		var by string
		err := tx.QueryRow(ctx, `SELECT id::text, name, kind, agent_registration,
			CASE WHEN loosen_requested_at > now() - make_interval(secs => $2) THEN loosen_requested_by ELSE '' END
			FROM surya.environments WHERE name = $1 FOR UPDATE`, name, OpenWindow.Seconds()).
			Scan(&e.ID, &e.Name, &e.Kind, &e.AgentRegistration, &by)
		if errors.Is(err, pgx.ErrNoRows) {
			return ErrNotFound
		} else if err != nil {
			return err
		}
		if err := m.authorizeAfter(ctx, "environment.loosen", &e, by); err != nil {
			return err
		}
		if e.AgentRegistration != RegistrationRequired {
			return fmt.Errorf("%w: the environment already accepts unregistered agents", ErrInvalid)
		}
		opened = by != ""
		event, sql, args := "environment.open_requested", `UPDATE surya.environments SET loosen_requested_by = $2,
			loosen_requested_at = now() WHERE id = $1`, []any{e.ID, p.Subject}
		if opened {
			event, sql, args = "environment.opened", `UPDATE surya.environments SET agent_registration = 'report',
				loosen_requested_by = NULL, loosen_requested_at = NULL, updated_at = now() WHERE id = $1`, []any{e.ID}
		}
		if _, err := audit.Append(ctx, tx, audit.Event{Type: event, TenantLevel: true, Payload: map[string]any{
			"environment": e.Name, "kind": e.Kind, "requested_by": by,
		}}); err != nil {
			return err
		}
		_, err = tx.Exec(ctx, sql, args...)
		return err
	})
	return opened && err == nil, err
}
