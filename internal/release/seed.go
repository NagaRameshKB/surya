package release

import (
	"context"
	"errors"
	"fmt"

	"github.com/jackc/pgx/v5"

	"github.com/NagaRameshKB/surya/internal/audit"
	"github.com/NagaRameshKB/surya/internal/release/bundle"
	"github.com/NagaRameshKB/surya/internal/tenancy"
)

// ErrNotDevelopment: SeedDevelopment with a production release key.
var ErrNotDevelopment = errors.New("release: seeding without GitHub is for the quick start only (development release key)")

// SeedBinding is the fixed binding the quick start's bundles are recorded under. No GitHub
// delivery can match it: the repository id is not a real one and no webhook secret exists.
//
// #nosec G101 -- WebhookSecretEnv names an environment variable that is never set; no credential.
var SeedBinding = Binding{
	RepositoryID: 1, Repository: "local/quickstart", Branch: "main",
	Workflow: ".github/workflows/quickstart.yml", PackPath: ".", WebhookSecretEnv: "SURYA_QUICKSTART_NO_WEBHOOK",
}

// SeedDevelopment stores and deploys a bundle into an entry environment without the GitHub
// gate (docs/design/quickstart.md, section 9). It refuses unless the release key is a
// development key: everything it signs then carries the development signature, which no
// production keyring verifies, so it can never load a pack into a production install.
// tenant and env name the entry environment; the bundle is validated exactly as Submit does.
func (s *Service) SeedDevelopment(ctx context.Context, tenant, env string, raw []byte) (Accepted, error) {
	if !s.Key.Valid() || !s.Key.Dev() || s.KeyID == "" {
		return Accepted{}, ErrNotDevelopment
	}
	bun, err := bundle.Decode(raw)
	if err != nil {
		return Accepted{}, fmt.Errorf("%w: %v", ErrInvalid, err)
	}
	pack, err := bundle.ValidateNew(bun)
	if err != nil {
		return Accepted{}, fmt.Errorf("%w: %v", ErrInvalid, err)
	}
	canon, err := bun.Encode()
	if err != nil {
		return Accepted{}, fmt.Errorf("%w: %v", ErrInvalid, err)
	}
	acc := Accepted{Digest: bundle.Digest(canon), Commit: bun.CommitSHA, Pack: pack.Name + "@" + pack.Version}
	sys := tenancy.WithPrincipal(ctx, tenancy.Principal{
		Issuer: "surya://release", Subject: "quickstart", TenantID: tenant, EnvironmentID: zeroEnv, EnvKind: "dev",
	})
	var kind string
	err = tenancy.WithTx(sys, s.DB, func(tx pgx.Tx) error {
		var bindingID string
		err := tx.QueryRow(sys, `SELECT kind FROM surya.environments WHERE id = $1`, env).Scan(&kind)
		if errors.Is(err, pgx.ErrNoRows) {
			return fmt.Errorf("%w: environment %s", ErrNotFound, env)
		} else if err != nil {
			return err
		}
		err = tx.QueryRow(sys, `SELECT id::text FROM surya.github_bindings WHERE repository_id = $1 AND branch = $2`,
			SeedBinding.RepositoryID, SeedBinding.Branch).Scan(&bindingID)
		if errors.Is(err, pgx.ErrNoRows) {
			err = tx.QueryRow(sys, `INSERT INTO surya.github_bindings (tenant_id, repository_id, repository, branch,
				workflow, pack_path, webhook_secret_env, deploy_env, created_by) VALUES ($1,$2,$3,$4,$5,$6,$7,$8,$9)
				RETURNING id::text`, tenant, SeedBinding.RepositoryID, SeedBinding.Repository, SeedBinding.Branch,
				SeedBinding.Workflow, SeedBinding.PackPath, SeedBinding.WebhookSecretEnv, env, "quickstart").Scan(&bindingID)
		}
		if err != nil {
			return err
		}
		var have string
		err = tx.QueryRow(sys, `SELECT digest FROM surya.release_bundles WHERE digest = $1`, acc.Digest).Scan(&have)
		if err == nil {
			return nil // seeded before: idempotent
		} else if !errors.Is(err, pgx.ErrNoRows) {
			return err
		}
		if err := claimNames(sys, tx, pack, bun.RepositoryID); err != nil {
			return err
		}
		// Audited before the bundle is stored (invariant 7), with the key that signs it.
		if _, err := audit.Append(sys, tx, audit.Event{
			Type: "release.bundle_seeded", TenantLevel: true, SystemActor: "quickstart",
			Payload: map[string]any{"digest": acc.Digest, "commit_sha": bun.CommitSHA, "pack": acc.Pack, "key_id": s.KeyID},
		}); err != nil {
			return err
		}
		_, err = tx.Exec(sys, `INSERT INTO surya.release_bundles (tenant_id, digest, binding_id, commit_sha, pack_name,
			pack_version, content, key_id, signature, submitted_by) VALUES ($1,$2,$3,$4,$5,$6,$7,$8,$9,$10)`,
			tenant, acc.Digest, bindingID, bun.CommitSHA, pack.Name, pack.Version, canon, s.KeyID,
			bundle.SignKey(s.Key, acc.Digest), "quickstart")
		return err
	})
	if err != nil {
		return acc, err
	}
	rel, err := s.deployEntry(tenancy.WithPrincipal(ctx, tenancy.Principal{
		Issuer: "surya://release", Subject: "quickstart", TenantID: tenant, EnvironmentID: env, EnvKind: kind,
	}), acc.Digest)
	acc.Deployed = rel
	return acc, err
}
