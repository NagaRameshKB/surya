package release

import (
	"context"
	"errors"
	"fmt"
	"regexp"

	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgconn"

	"github.com/NagaRameshKB/surya/internal/audit"
	"github.com/NagaRameshKB/surya/internal/envmgr"
	"github.com/NagaRameshKB/surya/internal/release/github"
	"github.com/NagaRameshKB/surya/internal/tenancy"
)

var uuidRE = regexp.MustCompile(`^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$`)

// Binding pins which repository, branch and release workflow may publish for a tenant, and
// which entry environment receives its bundles. The webhook secret is named, never stored.
type Binding struct {
	ID               string `json:"id"`
	RepositoryID     int64  `json:"repository_id"`
	Repository       string `json:"repository"`
	Branch           string `json:"branch"`
	Workflow         string `json:"workflow"`
	PackPath         string `json:"pack_path"`
	WebhookSecretEnv string `json:"webhook_secret_env"`
	DeployEnv        string `json:"deploy_environment"` // name
	DeployEnvID      string `json:"-"`
	DeployEnvKind    string `json:"-"`
}

func (b Binding) github() github.Binding {
	return github.Binding{RepositoryID: b.RepositoryID, Repository: b.Repository, Branch: b.Branch, Workflow: b.Workflow}
}

const bindingCols = `b.id::text, b.repository_id, b.repository, b.branch, b.workflow, b.pack_path,
	b.webhook_secret_env, e.name, e.id::text, e.kind
	FROM surya.github_bindings b JOIN surya.environments e ON e.tenant_id = b.tenant_id AND e.id = b.deploy_env`

func scanBinding(row pgx.Row) (Binding, error) {
	var b Binding
	err := row.Scan(&b.ID, &b.RepositoryID, &b.Repository, &b.Branch, &b.Workflow, &b.PackPath,
		&b.WebhookSecretEnv, &b.DeployEnv, &b.DeployEnvID, &b.DeployEnvKind)
	if errors.Is(err, pgx.ErrNoRows) {
		return Binding{}, ErrNotFound
	}
	return b, err
}

func getBinding(ctx context.Context, tx pgx.Tx, id string) (Binding, error) {
	if !uuidRE.MatchString(id) {
		return Binding{}, ErrNotFound
	}
	return scanBinding(tx.QueryRow(ctx, `SELECT `+bindingCols+` WHERE b.id = $1`, id))
}

// Bind creates a repository binding (github.bind: tenant admin with MFA). The deploy
// environment must be an entry environment (no promotion source) and never prod.
func (s *Service) Bind(ctx context.Context, in Binding) (Binding, error) {
	if _, err := s.authorize(ctx, "github.bind", ""); err != nil {
		return Binding{}, err
	}
	if in.PackPath == "" {
		in.PackPath = "."
	}
	err := tenancy.WithTx(ctx, s.DB, func(tx pgx.Tx) error {
		envs, err := envmgr.ListTx(ctx, tx)
		if err != nil {
			return err
		}
		var target *envmgr.Env
		for i := range envs {
			if envs[i].Name == in.DeployEnv {
				target = &envs[i]
			}
		}
		switch {
		case target == nil:
			return fmt.Errorf("%w: deploy environment %q does not exist", ErrInvalid, in.DeployEnv)
		case target.Kind == "prod" || target.PromoteFromID != "":
			return fmt.Errorf("%w: bundles deploy only into an entry environment that is not prod", ErrInvalid)
		}
		if _, err := audit.Append(ctx, tx, audit.Event{Type: "github.bound", TenantLevel: true, Payload: map[string]any{
			"repository_id": in.RepositoryID, "repository": in.Repository, "branch": in.Branch, "workflow": in.Workflow,
			"pack_path": in.PackPath, "webhook_secret_env": in.WebhookSecretEnv, "deploy_environment": in.DeployEnv,
		}}); err != nil {
			return err
		}
		p, _ := tenancy.From(ctx)
		err = tx.QueryRow(ctx, `INSERT INTO surya.github_bindings (tenant_id, repository_id, repository, branch,
			workflow, pack_path, webhook_secret_env, deploy_env, created_by) VALUES ($1,$2,$3,$4,$5,$6,$7,$8,$9)
			RETURNING id::text`, p.TenantID, in.RepositoryID, in.Repository, in.Branch, in.Workflow, in.PackPath,
			in.WebhookSecretEnv, target.ID, p.Actor()).Scan(&in.ID)
		var pe *pgconn.PgError
		switch {
		case errors.As(err, &pe) && pe.Code == "23505":
			return fmt.Errorf("%w: repository branch already bound", ErrConflict)
		case errors.As(err, &pe) && pe.Code == "23514":
			return fmt.Errorf("%w: %s", ErrInvalid, pe.ConstraintName)
		}
		in.DeployEnvID, in.DeployEnvKind = target.ID, target.Kind
		return err
	})
	return in, err
}

// Bindings lists the tenant's repository bindings.
func (s *Service) Bindings(ctx context.Context) ([]Binding, error) {
	if _, err := s.authorize(ctx, "release.read", ""); err != nil {
		return nil, err
	}
	var out []Binding
	err := tenancy.WithTx(ctx, s.DB, func(tx pgx.Tx) error {
		rows, err := tx.Query(ctx, `SELECT `+bindingCols+` ORDER BY b.repository, b.branch`)
		if err != nil {
			return err
		}
		defer rows.Close()
		for rows.Next() {
			b, err := scanBinding(rows)
			if err != nil {
				return err
			}
			out = append(out, b)
		}
		return rows.Err()
	})
	return out, err
}
