package release

import (
	"context"
	"errors"
	"fmt"

	"github.com/jackc/pgx/v5"

	"github.com/NagaRameshKB/surya/contracts"
	"github.com/NagaRameshKB/surya/internal/tenancy"
)

// Several packs share an environment (docs/design/agent-registration.md, section 12). Each has
// its own current release; names tell them apart, so a name has one owner.

const selectRelease = `SELECT h.id::text, h.environment_id::text, h.digest, h.commit_sha, h.action,
	coalesce(h.promotion_id::text, ''), h.actor, h.released_at, b.pack_name, c.release_id IS NOT NULL
	FROM surya.release_history h JOIN surya.release_bundles b ON b.digest = h.digest
	LEFT JOIN surya.release_current c ON c.release_id = h.id`

func scanRelease(row pgx.Row) (Release, error) {
	var r Release
	err := row.Scan(&r.ID, &r.Environment, &r.Digest, &r.Commit, &r.Action, &r.PromotionID, &r.Actor,
		&r.ReleasedAt, &r.Pack, &r.Current)
	return r, err
}

// current returns the environment's current release of digest's pack if that release is digest,
// else ErrNotFound.
func current(ctx context.Context, tx pgx.Tx, digest string) (Release, error) {
	r, err := scanRelease(tx.QueryRow(ctx, selectRelease+` WHERE c.release_id IS NOT NULL AND h.digest = $1`, digest))
	if errors.Is(err, pgx.ErrNoRows) {
		return Release{}, ErrNotFound
	}
	return r, err
}

// claimNames makes repository the owner of the pack's name and its agents' names in the whole
// tenant, or refuses with ErrConflict when another repository owns one.
func claimNames(ctx context.Context, tx pgx.Tx, pack *contracts.Pack, repository int64) error {
	p, err := tenancy.From(ctx)
	if err != nil {
		return err
	}
	claim := func(kind, name string) error {
		if _, err := tx.Exec(ctx, `INSERT INTO surya.release_names (tenant_id, kind, name, repository_id)
			VALUES ($1, $2, $3, $4) ON CONFLICT DO NOTHING`, p.TenantID, kind, name, repository); err != nil {
			return err
		}
		var owner int64
		if err := tx.QueryRow(ctx, `SELECT repository_id FROM surya.release_names WHERE kind = $1 AND name = $2`,
			kind, name).Scan(&owner); err != nil {
			return err
		}
		if owner != repository {
			return fmt.Errorf("%w: the %s name %q belongs to another repository", ErrConflict, kind, name)
		}
		return nil
	}
	if err := claim("pack", pack.Name); err != nil {
		return err
	}
	for _, name := range sortedKeys(pack.Agents) {
		if err := claim("agent", name); err != nil {
			return err
		}
	}
	return nil
}

// replaced returns the packs a release of pack replaces: the pack itself, and any other pack
// whose current release came through the same binding (a binding has one pack, so another name
// there means the pack was renamed).
func replaced(ctx context.Context, tx pgx.Tx, pack *openPack) ([]string, error) {
	rows, err := tx.Query(ctx, `SELECT c.pack_name FROM surya.release_current c
		JOIN surya.release_history h ON h.id = c.release_id JOIN surya.release_bundles b ON b.digest = h.digest
		WHERE b.binding_id = $1 AND c.pack_name <> $2 ORDER BY 1`, pack.Binding, pack.Name)
	if err != nil {
		return nil, err
	}
	renamed, err := pgx.CollectRows(rows, pgx.RowTo[string])
	if err != nil {
		return nil, err
	}
	return append([]string{pack.Name}, renamed...), nil
}

// claim checks that the pack may be released into the environment and returns the packs this
// release replaces.
func (s *Service) claim(ctx context.Context, tx pgx.Tx, pack *openPack) ([]string, error) {
	if err := claimNames(ctx, tx, pack.Pack, pack.Repository); err != nil {
		return nil, err
	}
	replaces, err := replaced(ctx, tx, pack)
	if err != nil {
		return nil, err
	}
	// A name that another pack is using here is refused: taking it over would change or, on that
	// pack's next release, remove something the other team reviewed.
	var kind, name, owner string
	err = tx.QueryRow(ctx, `SELECT kind, name, pack_name FROM (
		  SELECT 'tool' AS kind, name, pack_name FROM surya.tool_registry WHERE name = ANY($1)
		  UNION ALL SELECT 'agent', name, pack_name FROM surya.agent_registry WHERE name = ANY($2) AND status = 'active'
		  UNION ALL SELECT 'agent', agent, pack_name FROM surya.agent_deployments WHERE agent = ANY($2)
		) used WHERE NOT (pack_name = ANY($3)) ORDER BY kind, name LIMIT 1`,
		sortedKeys(pack.Tools), sortedKeys(pack.Agents), replaces).Scan(&kind, &name, &owner)
	switch {
	case errors.Is(err, pgx.ErrNoRows):
		return replaces, nil
	case err != nil:
		return nil, err
	}
	return nil, fmt.Errorf("%w: the %s %q is already released here by pack %q", ErrConflict, kind, name, owner)
}

// retire removes what the replaced packs had released and pack no longer has: agents lose their
// deployment and active record, tools are quarantined. Rows that no release owns (registered by
// hand, or before packs were tracked) are treated as before: not in the release, so not active.
func retire(ctx context.Context, tx pgx.Tx, pack *openPack, replaces []string, digest string) error {
	agents := sortedKeys(pack.Agents)
	for _, q := range []struct {
		sql  string
		args []any
	}{
		{`DELETE FROM surya.agent_deployments WHERE (pack_name IS NULL OR pack_name = ANY($1))
			AND NOT (agent = ANY($2))`, []any{replaces, sortedKeys(pack.Prompts)}},
		{`UPDATE surya.agent_registry SET status = 'retired' WHERE status = 'active' AND pack_name = ANY($1)
			AND NOT (name = ANY($2))`, []any{replaces, agents}},
		// A retired agent's logins end with it; releasing it again needs new ones.
		{`DELETE FROM surya.agent_logins l USING surya.agent_registry r
			WHERE r.name = l.agent AND r.status = 'retired'`, nil},
		{`UPDATE surya.tool_registry SET pack_name = $1 WHERE name = ANY($2)`, []any{pack.Name, sortedKeys(pack.Tools)}},
		{
			`UPDATE surya.tool_registry SET pack_name = NULL, status = 'quarantined',
			status_reason = CASE WHEN status = 'active' THEN $3 ELSE status_reason END
			WHERE (pack_name = ANY($1) OR (pack_name IS NULL AND status = 'active')) AND NOT (name = ANY($2))`,
			[]any{replaces, sortedKeys(pack.Tools), "not in release " + digest},
		},
		{`DELETE FROM surya.release_current WHERE pack_name = ANY($1) AND pack_name <> $2`, []any{replaces, pack.Name}},
	} {
		if _, err := tx.Exec(ctx, q.sql, q.args...); err != nil {
			return err
		}
	}
	return nil
}
