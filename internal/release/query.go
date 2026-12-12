package release

import (
	"context"
	"encoding/json"
	"strings"

	"github.com/jackc/pgx/v5"

	"github.com/NagaRameshKB/surya/contracts"
	"github.com/NagaRameshKB/surya/internal/envmgr"
	"github.com/NagaRameshKB/surya/internal/tenancy"
)

// History returns the caller's environment's releases, newest first (at most 200).
func (s *Service) History(ctx context.Context) ([]Release, error) {
	if _, err := s.authorize(ctx, "release.read", ""); err != nil {
		return nil, err
	}
	var out []Release
	err := tenancy.WithTx(ctx, s.DB, func(tx pgx.Tx) error {
		rows, err := tx.Query(ctx, `SELECT id::text, environment_id::text, digest, commit_sha, action,
			coalesce(promotion_id::text, ''), actor, released_at FROM surya.release_history
			ORDER BY released_at DESC, id LIMIT 200`)
		if err != nil {
			return err
		}
		defer rows.Close()
		for rows.Next() {
			var r Release
			if err := rows.Scan(&r.ID, &r.Environment, &r.Digest, &r.Commit, &r.Action, &r.PromotionID,
				&r.Actor, &r.ReleasedAt); err != nil {
				return err
			}
			out = append(out, r)
		}
		return rows.Err()
	})
	return out, err
}

// Promotions returns the caller's environment's promotions, newest first (at most 100).
func (s *Service) Promotions(ctx context.Context) ([]Promotion, error) {
	if _, err := s.authorize(ctx, "release.read", ""); err != nil {
		return nil, err
	}
	var out []Promotion
	err := tenancy.WithTx(ctx, s.DB, func(tx pgx.Tx) error {
		rows, err := tx.Query(ctx, `SELECT p.id::text, p.environment_id::text, p.source_env::text, p.digest,
			coalesce(p.eval_run_id::text, ''), p.requested_by, p.status, p.expires_at, e.approvals_required,
			(SELECT count(*) FROM surya.promotion_approvals a WHERE a.promotion_id = p.id)
			FROM surya.promotions p JOIN surya.environments e ON e.tenant_id = p.tenant_id AND e.id = p.environment_id
			ORDER BY p.created_at DESC, p.id LIMIT 100`)
		if err != nil {
			return err
		}
		defer rows.Close()
		for rows.Next() {
			var p Promotion
			if err := rows.Scan(&p.ID, &p.Target, &p.Source, &p.Digest, &p.EvalRunID, &p.RequestedBy, &p.Status,
				&p.ExpiresAt, &p.Required, &p.Approvals); err != nil {
				return err
			}
			out = append(out, p)
		}
		return rows.Err()
	})
	return out, err
}

// Current returns the caller's environment's current release and its pack, re-verified
// (digest, release signature, schemas) exactly as a deploy would.
func (s *Service) Current(ctx context.Context) (Release, *contracts.Pack, envmgr.Env, error) {
	var rel Release
	var pack *contracts.Pack
	var env envmgr.Env
	err := s.inEnv(ctx, func(tx pgx.Tx, e envmgr.Env) error {
		env = e
		var err error
		if rel, err = current(ctx, tx); err != nil {
			return err
		}
		op, err := s.open(ctx, tx, rel.Digest)
		if err == nil {
			pack = op.Pack
		}
		return err
	})
	return rel, pack, env, err
}

// MarshalJSON shows the actor without the identity provider's URL: the subject for people, the
// full surya:// id for system actors. The audit ledger keeps issuer#subject.
func (r Release) MarshalJSON() ([]byte, error) {
	type plain Release
	return json.Marshal(struct {
		plain
		Actor string `json:"actor"`
	}{plain(r), DisplayActor(r.Actor)})
}

// DisplayActor is actor (issuer#subject) as shown in API responses.
func DisplayActor(actor string) string {
	if strings.HasPrefix(actor, "surya://") {
		return actor
	}
	return actor[strings.LastIndex(actor, "#")+1:]
}
