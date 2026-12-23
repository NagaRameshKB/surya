package release

import (
	"context"
	"errors"
	"fmt"
	"sort"
	"time"

	"github.com/jackc/pgx/v5"

	"github.com/NagaRameshKB/surya/contracts"
	"github.com/NagaRameshKB/surya/internal/audit"
	"github.com/NagaRameshKB/surya/internal/envmgr"
	agentreg "github.com/NagaRameshKB/surya/internal/registry/agents"
	"github.com/NagaRameshKB/surya/internal/registry/prompts"
	"github.com/NagaRameshKB/surya/internal/registry/tools"
	"github.com/NagaRameshKB/surya/internal/release/bundle"
	"github.com/NagaRameshKB/surya/internal/tenancy"
)

// Release is one entry of an environment's release history.
type Release struct {
	ID          string    `json:"id"`
	Environment string    `json:"environment_id"`
	Digest      string    `json:"digest"`
	Commit      string    `json:"commit_sha"`
	Action      string    `json:"action"`
	PromotionID string    `json:"promotion_id,omitempty"`
	Actor       string    `json:"-"` // issuer#subject, as audited; the API shows DisplayActor
	ReleasedAt  time.Time `json:"released_at"`
	Pack        string    `json:"pack"`
	Current     bool      `json:"current"` // the environment's current release of Pack
}

// deployEntry deploys a newly accepted bundle into the binding's entry environment unless it
// is already the current release there. ctx is the system principal of that environment.
func (s *Service) deployEntry(ctx context.Context, digest string) (*Release, error) {
	var rel *Release
	err := s.inEnv(ctx, func(tx pgx.Tx, env envmgr.Env) error {
		if env.Kind == "prod" || env.PromoteFromID != "" {
			return fmt.Errorf("%w: %s is not an entry environment", ErrForbidden, env.Name)
		}
		if _, err := current(ctx, tx, digest); err == nil {
			return nil
		}
		r, err := s.materialize(ctx, tx, env, digest, "deploy", "")
		rel = &r
		return err
	})
	return rel, err
}

// inEnv runs fn in one transaction scoped to the caller's environment, with its configuration.
// A verification failure is audited in its own transaction, since fn's is rolled back.
func (s *Service) inEnv(ctx context.Context, fn func(pgx.Tx, envmgr.Env) error) error {
	p, err := tenancy.From(ctx)
	if err != nil {
		return err
	}
	err = tenancy.WithTx(ctx, s.DB, func(tx pgx.Tx) error {
		env, err := envmgr.GetTx(ctx, tx, p.EnvironmentID)
		if err != nil {
			return err
		}
		return fn(tx, env)
	})
	var ve verifyError
	if errors.As(err, &ve) {
		_ = audit.Recorder{DB: s.DB}.Record(ctx, audit.Event{
			Type: "release.verify_failed", SystemActor: "release",
			Payload: map[string]any{"digest": ve.digest, "reason": ve.err.Error()},
		})
	}
	return err
}

type verifyError struct {
	digest string
	err    error
}

func (e verifyError) Error() string { return ErrVerify.Error() + ": " + e.err.Error() }
func (e verifyError) Unwrap() error { return ErrVerify }

// materialize makes digest the environment's release inside tx: re-verify the stored bundle,
// check every tool server against the endpoint allowlist, audit, register the prompts and
// tool manifests signed by the release key, point every agent at this commit, retire the
// pack's agents and tools that are not in the bundle, and append the history entry. Other
// packs of the environment are not touched.
func (s *Service) materialize(ctx context.Context, tx pgx.Tx, env envmgr.Env, digest, action, promotionID string) (Release, error) {
	pack, err := s.open(ctx, tx, digest)
	if err != nil {
		return Release{}, err
	}
	commit := pack.Commit
	toolNames := sortedKeys(pack.Tools)
	for _, name := range toolNames {
		if srv := pack.Tools[name].Server; !env.Allows(srv) {
			return Release{}, fmt.Errorf("%w: tool %s server %s is outside %s's endpoint allowlist", ErrGate, name, srv, env.Name)
		}
	}
	agents := sortedKeys(pack.Agents)
	p, err := tenancy.From(ctx)
	if err != nil {
		return Release{}, err
	}
	replaces, err := s.claim(ctx, tx, pack)
	if err != nil {
		return Release{}, err
	}
	shared, err := s.shared(ctx, tx, pack, replaces)
	if err != nil {
		return Release{}, err
	}
	affected, err := s.affected(ctx, tx, pack)
	if err != nil {
		return Release{}, err
	}
	if _, err := audit.Append(ctx, tx, audit.Event{Type: "release." + action, Payload: map[string]any{
		"digest": digest, "commit_sha": commit, "environment": env.Name, "promotion_id": promotionID,
		"agents": agents, "tools": toolNames, "pack": pack.Name + "@" + pack.Version, "affected": affected,
	}}); err != nil {
		return Release{}, err
	}
	for _, name := range toolNames {
		msig, err := tools.SignManifestKey(s.Key, pack.ToolDocs[name])
		if err == nil {
			_, err = s.Tools.RegisterTx(ctx, tx, pack.ToolDocs[name], s.KeyID, msig)
		}
		if err != nil {
			return Release{}, fmt.Errorf("release: register tool %s: %w", name, err)
		}
	}
	reg := &agentreg.Registry{DB: s.DB, Keys: s.Trusted}
	src := agentreg.Source{Pack: pack.Name, CommitSHA: commit, BundleDigest: digest}
	for _, agent := range agents {
		doc, err := withReviewed(pack.AgentDocs[agent], shared)
		if err == nil {
			err = reg.RegisterTx(ctx, tx, doc, src, s.KeyID, s.Key)
		}
		if err != nil {
			return Release{}, fmt.Errorf("release: register agent %s: %w", agent, err)
		}
	}
	prompted := sortedKeys(pack.Prompts) // an external agent may have no prompt, hence no deployment
	for _, agent := range prompted {
		text := pack.Prompts[agent]
		pr, err := s.Prompts.RegisterTx(ctx, tx, agent, commit, text, s.KeyID, prompts.SignKey(s.Key, agent, commit, text))
		if err != nil {
			return Release{}, fmt.Errorf("release: register prompt %s: %w", agent, err)
		}
		if _, err := tx.Exec(ctx, `INSERT INTO surya.agent_deployments (tenant_id, environment_id, agent, commit_sha,
			bundle_digest, prompt_sha256, pack_name, deployed_at) VALUES ($1, $2, $3, $4, $5, $6, $7, clock_timestamp())
			ON CONFLICT (tenant_id, environment_id, agent, commit_sha) DO UPDATE SET bundle_digest = EXCLUDED.bundle_digest,
			prompt_sha256 = EXCLUDED.prompt_sha256, pack_name = EXCLUDED.pack_name, deployed_at = EXCLUDED.deployed_at`,
			p.TenantID, p.EnvironmentID, agent, commit, digest, pr.SHA256, pack.Name); err != nil {
			return Release{}, err
		}
	}
	if err := retire(ctx, tx, pack, replaces, digest); err != nil {
		return Release{}, err
	}
	r := Release{
		Environment: p.EnvironmentID, Digest: digest, Commit: commit, Action: action, PromotionID: promotionID,
		Actor: p.Actor(), Pack: pack.Name, Current: true,
	}
	var promo *string
	if promotionID != "" {
		promo = &promotionID
	}
	err = tx.QueryRow(ctx, `INSERT INTO surya.release_history (tenant_id, environment_id, digest, commit_sha, action,
		promotion_id, actor) VALUES ($1, $2, $3, $4, $5, $6, $7) RETURNING id::text, released_at`,
		p.TenantID, p.EnvironmentID, digest, commit, action, promo, r.Actor).Scan(&r.ID, &r.ReleasedAt)
	if err != nil {
		return Release{}, err
	}
	_, err = tx.Exec(ctx, `INSERT INTO surya.release_current (tenant_id, environment_id, pack_name, release_id)
		VALUES ($1, $2, $3, $4) ON CONFLICT (tenant_id, environment_id, pack_name)
		DO UPDATE SET release_id = EXCLUDED.release_id`, p.TenantID, p.EnvironmentID, pack.Name, r.ID)
	return r, err
}

// open reads a stored bundle and re-verifies it: digest over the stored bytes, release
// signature, canonical form, the stored commit, and the pack schemas and CODEOWNERS.
func (s *Service) open(ctx context.Context, tx pgx.Tx, digest string) (*openPack, error) {
	var content, sig []byte
	var keyID, commit, binding string
	err := tx.QueryRow(ctx, `SELECT content, key_id, signature, commit_sha, binding_id::text FROM surya.release_bundles
		WHERE digest = $1`, digest).Scan(&content, &keyID, &sig, &commit, &binding)
	if errors.Is(err, pgx.ErrNoRows) {
		return nil, ErrNotFound
	} else if err != nil {
		return nil, err
	}
	b, err := bundle.Open(s.Trusted, digest, content, keyID, sig)
	if err == nil && b.CommitSHA != commit {
		err = errors.New("commit does not match the stored row")
	}
	if err != nil {
		return nil, verifyError{digest, err}
	}
	pack, err := bundle.Validate(b)
	if err != nil {
		return nil, verifyError{digest, err}
	}
	return &openPack{Pack: pack, Commit: commit, Repository: b.RepositoryID, Binding: binding}, nil
}

type openPack struct {
	*contracts.Pack
	Commit     string
	Repository int64  // from the signed bundle
	Binding    string // the binding it was submitted through
}

func sortedKeys[V any](m map[string]V) []string {
	out := make([]string, 0, len(m))
	for k := range m {
		out = append(out, k)
	}
	sort.Strings(out)
	return out
}
