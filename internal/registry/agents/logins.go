package agents

import (
	"context"
	"errors"
	"fmt"
	"regexp"
	"time"

	"github.com/jackc/pgx/v5"

	"github.com/NagaRameshKB/surya/internal/audit"
	"github.com/NagaRameshKB/surya/internal/authz"
	"github.com/NagaRameshKB/surya/internal/registry/signing"
	"github.com/NagaRameshKB/surya/internal/tenancy"
)

// MaxLogins is how many logins one agent may have in an environment: two, so that a login can
// be rotated without stopping the agent.
const MaxLogins = 2

// Login states.
const (
	LoginPending = "pending" // prod: waits for a security reviewer
	LoginActive  = "active"
)

// Errors of the login API.
var (
	ErrNotFound    = errors.New("agents: not found")
	ErrForbidden   = errors.New("agents: not permitted")
	ErrConflict    = errors.New("agents: conflict")
	ErrUnavailable = errors.New("agents: unavailable")
)

const loginSigningKind = "agent-login"

// identityRE accepts an issuer or subject without white space or control characters.
var identityRE = regexp.MustCompile(`^[\x21-\x7e]{1,255}$`)

// Login ties one login (issuer, subject) of the caller's environment to one external agent.
type Login struct {
	ID          string    `json:"id"`
	Agent       string    `json:"agent"`
	Issuer      string    `json:"issuer"`
	Subject     string    `json:"subject"`
	Status      string    `json:"status"`
	RequestedBy string    `json:"requested_by"`
	ConfirmedBy string    `json:"confirmed_by,omitempty"`
	CreatedAt   time.Time `json:"created_at"`
	Verified    bool      `json:"verified"` // false: the stored row was edited and is refused
}

// Authorizer is satisfied by *authz.Authorizer.
type Authorizer interface {
	Decide(ctx context.Context, action string, res authz.Resource) (authz.Decision, error)
}

// Logins manages the logins of external agents. Rows are signed with the release key.
type Logins struct {
	Registry *Registry
	Authz    Authorizer
	Issuer   string // the identity provider both gateways trust; the default issuer of a binding
	KeyID    string
	Key      signing.PrivateKey
}

// signed is what the release key signs: everything the gateways act on, in its scope.
func (l Login) signed(p tenancy.Principal) ([]byte, error) {
	s, err := audit.Canonical(map[string]any{
		"tenant": p.TenantID, "environment": p.EnvironmentID, "issuer": l.Issuer, "subject": l.Subject, "id": l.ID,
		"agent": l.Agent, "status": l.Status, "requested_by": l.RequestedBy, "confirmed_by": l.ConfirmedBy,
	})
	return []byte(s), err
}

const loginCols = `l.id::text, l.agent, l.issuer, l.subject, l.status, l.requested_by, l.confirmed_by, l.created_at,
	l.key_id, l.signature`

// scanLogin reads one loginCols row and verifies it.
func (r *Registry) scanLogin(p tenancy.Principal, row pgx.Row) (Login, error) {
	var l Login
	var keyID string
	var sig []byte
	err := row.Scan(&l.ID, &l.Agent, &l.Issuer, &l.Subject, &l.Status, &l.RequestedBy, &l.ConfirmedBy, &l.CreatedAt, &keyID, &sig)
	if err != nil {
		return Login{}, err
	}
	msg, err := l.signed(p)
	l.Verified = err == nil && r.Keys.Verify(keyID, loginSigningKind, msg, sig) == nil
	return l, nil
}

func (s *Logins) sign(p tenancy.Principal, l Login) ([]byte, error) {
	msg, err := l.signed(p)
	if err != nil {
		return nil, err
	}
	sig := s.Key.Sign(loginSigningKind, msg)
	return sig, s.Registry.Keys.Verify(s.KeyID, loginSigningKind, msg, sig)
}

func (s *Logins) authorize(ctx context.Context, action, requestedBy string, operators ...string) (tenancy.Principal, error) {
	p, err := tenancy.From(ctx)
	if err != nil {
		return p, errors.Join(ErrForbidden, err)
	}
	d, err := s.Authz.Decide(ctx, action, authz.Resource{
		TenantID: p.TenantID, EnvironmentID: p.EnvironmentID, EnvKind: p.EnvKind, RequestedBy: requestedBy, Operators: operators,
	})
	if err != nil {
		return p, errors.Join(ErrUnavailable, err)
	}
	if !d.Allow {
		return p, fmt.Errorf("%w: %v", ErrForbidden, d.Reasons)
	}
	return p, nil
}

// List returns the logins of agent.
func (s *Logins) List(ctx context.Context, agent string) ([]Login, error) {
	p, err := s.authorize(ctx, "agent.read", "")
	if err != nil {
		return nil, err
	}
	out := []Login{}
	err = tenancy.WithTx(ctx, s.Registry.DB, func(tx pgx.Tx) error {
		rows, err := tx.Query(ctx, `SELECT `+loginCols+` FROM surya.agent_logins l WHERE l.agent = $1 ORDER BY l.created_at, l.id`, agent)
		if err != nil {
			return err
		}
		defer rows.Close()
		for rows.Next() {
			l, err := s.Registry.scanLogin(p, rows)
			if err != nil {
				return err
			}
			out = append(out, l)
		}
		return rows.Err()
	})
	return out, classify(err)
}

// Bind gives agent the login (issuer, subject). In prod it stays pending until a security
// reviewer confirms it.
func (s *Logins) Bind(ctx context.Context, agent, issuer, subject string) (Login, error) {
	p, err := s.authorize(ctx, "agent.bind_login", "")
	if err != nil {
		return Login{}, err
	}
	if issuer == "" {
		issuer = s.Issuer
	}
	if !identityRE.MatchString(issuer) || !identityRE.MatchString(subject) {
		return Login{}, fmt.Errorf("%w: issuer and subject are 1 to 255 printable characters", ErrInvalid)
	}
	l := Login{Agent: agent, Issuer: issuer, Subject: subject, Status: LoginActive, RequestedBy: p.Subject, Verified: true}
	if p.EnvKind == "prod" {
		l.Status = LoginPending
	}
	err = tenancy.WithTx(ctx, s.Registry.DB, func(tx pgx.Tx) error {
		// The lock serialises bindings of one agent, so the count below holds.
		a, err := s.Registry.scan(p, tx.QueryRow(ctx, selectAgent+` WHERE name = $1 FOR UPDATE`, agent))
		if errors.Is(err, pgx.ErrNoRows) || (err == nil && !a.Registered()) {
			return fmt.Errorf("%w: no registered agent %q", ErrNotFound, agent)
		} else if err != nil {
			return err
		}
		if !a.External() {
			return fmt.Errorf("%w: SURYA runs this agent itself; it has no login", ErrInvalid)
		}
		var n, used int
		if err := tx.QueryRow(ctx, `SELECT count(*) FILTER (WHERE agent = $1), count(*) FILTER (WHERE issuer = $2 AND subject = $3)
			FROM surya.agent_logins`, agent, issuer, subject).Scan(&n, &used); err != nil {
			return err
		}
		if used > 0 {
			return fmt.Errorf("%w: this login already belongs to an agent", ErrConflict)
		}
		if n >= MaxLogins {
			return fmt.Errorf("%w: an agent has at most %d logins; remove one first", ErrConflict, MaxLogins)
		}
		if err := tx.QueryRow(ctx, `SELECT gen_random_uuid()::text`).Scan(&l.ID); err != nil {
			return err
		}
		sig, err := s.sign(p, l)
		if err != nil {
			return err
		}
		if err := record(ctx, tx, "agent.login_bound", l); err != nil {
			return err
		}
		err = tx.QueryRow(ctx, `INSERT INTO surya.agent_logins (tenant_id, environment_id, issuer, subject, id, agent, status,
			requested_by, key_id, signature) VALUES ($1, $2, $3, $4, $5, $6, $7, $8, $9, $10)
			ON CONFLICT DO NOTHING RETURNING created_at`,
			p.TenantID, p.EnvironmentID, l.Issuer, l.Subject, l.ID, l.Agent, l.Status, l.RequestedBy, s.KeyID, sig).Scan(&l.CreatedAt)
		if errors.Is(err, pgx.ErrNoRows) { // bound to another agent at the same moment
			return fmt.Errorf("%w: this login already belongs to an agent", ErrConflict)
		}
		return err
	})
	if err != nil {
		return Login{}, classify(err)
	}
	return l, nil
}

// Confirm activates a pending login. The policy wants a security reviewer who neither requested
// it nor operates the agent.
func (s *Logins) Confirm(ctx context.Context, agent, id string) (Login, error) {
	var l Login
	err := s.change(ctx, agent, id, func(tx pgx.Tx, cur Login) error {
		ops, err := s.Registry.Operators(ctx, tx, agent)
		if err != nil {
			return err
		}
		p, err := s.authorize(ctx, "agent.confirm_login", cur.RequestedBy, ops...)
		if err != nil {
			return err
		}
		if !cur.Verified || cur.Status != LoginPending {
			return fmt.Errorf("%w: the login is not waiting for confirmation", ErrConflict)
		}
		l = cur
		l.Status, l.ConfirmedBy = LoginActive, p.Subject
		sig, err := s.sign(p, l)
		if err != nil {
			return err
		}
		if err := record(ctx, tx, "agent.login_confirmed", l); err != nil {
			return err
		}
		_, err = tx.Exec(ctx, `UPDATE surya.agent_logins SET status = $2, confirmed_by = $3, key_id = $4, signature = $5
			WHERE id = $1`, id, l.Status, l.ConfirmedBy, s.KeyID, sig)
		return err
	})
	return l, err
}

// Remove ends a login. Gateways may still accept it for ResolveTTL.
func (s *Logins) Remove(ctx context.Context, agent, id string) error {
	return s.change(ctx, agent, id, func(tx pgx.Tx, cur Login) error {
		if _, err := s.authorize(ctx, "agent.bind_login", ""); err != nil {
			return err
		}
		if err := record(ctx, tx, "agent.login_removed", cur); err != nil {
			return err
		}
		_, err := tx.Exec(ctx, `DELETE FROM surya.agent_logins WHERE id = $1`, id)
		return err
	})
}

// change runs f on the locked login id of agent. Callers who may not even list logins learn
// nothing about which ids exist.
func (s *Logins) change(ctx context.Context, agent, id string, f func(pgx.Tx, Login) error) error {
	p, err := s.authorize(ctx, "agent.read", "")
	if err != nil {
		return err
	}
	return classify(tenancy.WithTx(ctx, s.Registry.DB, func(tx pgx.Tx) error {
		l, err := s.Registry.scanLogin(p, tx.QueryRow(ctx, `SELECT `+loginCols+` FROM surya.agent_logins l
			WHERE l.id::text = $1 AND l.agent = $2 FOR UPDATE`, id, agent))
		if errors.Is(err, pgx.ErrNoRows) {
			return ErrNotFound
		} else if err != nil {
			return err
		}
		return f(tx, l)
	}))
}

func record(ctx context.Context, tx pgx.Tx, event string, l Login) error {
	_, err := audit.Append(ctx, tx, audit.Event{Type: event, Payload: map[string]any{
		"login_id": l.ID, "agent": l.Agent, "issuer": l.Issuer, "subject": l.Subject, "status": l.Status,
		"requested_by": l.RequestedBy, "confirmed_by": l.ConfirmedBy,
	}})
	return err
}

// classify marks every error that is not one of this package's as an outage.
func classify(err error) error {
	for _, known := range []error{nil, ErrInvalid, ErrNotFound, ErrForbidden, ErrConflict, ErrUnavailable} {
		if errors.Is(err, known) {
			return err
		}
	}
	return errors.Join(ErrUnavailable, err)
}
