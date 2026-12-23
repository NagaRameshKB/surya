package release

import (
	"context"
	"errors"
	"fmt"
	"strings"

	"github.com/jackc/pgx/v5"

	"github.com/NagaRameshKB/surya/internal/audit"
	"github.com/NagaRameshKB/surya/internal/release/bundle"
	"github.com/NagaRameshKB/surya/internal/release/github"
	"github.com/NagaRameshKB/surya/internal/tenancy"
)

// Delivery is one webhook request as received.
type Delivery struct {
	Tenant, Binding string
	Event, ID       string // X-GitHub-Event, X-GitHub-Delivery
	Signature       string // X-Hub-Signature-256
	Body            []byte
}

// WebhookResult says what a verified delivery did.
type WebhookResult struct {
	Recorded bool   `json:"recorded"` // a push to the bound branch was recorded
	Commit   string `json:"commit_sha,omitempty"`
}

// lookup resolves a binding for an unauthenticated request; any miss is ErrUnauthorized so
// that tenants and bindings cannot be enumerated.
func (s *Service) lookup(ctx context.Context, tenant, id string) (context.Context, Binding, error) {
	if !uuidRE.MatchString(tenant) || !uuidRE.MatchString(id) {
		return nil, Binding{}, ErrUnauthorized
	}
	sys := systemCtx(ctx, tenant, zeroEnv, "dev")
	var b Binding
	err := tenancy.WithTx(sys, s.DB, func(tx pgx.Tx) error {
		var err error
		b, err = getBinding(sys, tx, id)
		return err
	})
	if errors.Is(err, ErrNotFound) {
		return nil, Binding{}, ErrUnauthorized
	}
	return sys, b, err
}

// Webhook verifies and records a GitHub delivery: HMAC over the raw body with the binding's
// secret, then one transaction that audits, claims the delivery id (a replay is refused) and
// records a push to the bound branch.
func (s *Service) Webhook(ctx context.Context, d Delivery) (WebhookResult, error) {
	sys, b, err := s.lookup(ctx, d.Tenant, d.Binding)
	if err != nil {
		return WebhookResult{}, err
	}
	secret := []byte(s.Getenv(b.WebhookSecretEnv))
	if len(secret) < github.MinSecretBytes || github.VerifySignature(secret, d.Body, d.Signature) != nil {
		return WebhookResult{}, ErrUnauthorized
	}
	if !github.ValidDelivery(d.ID) || d.Event == "" || len(d.Event) > 64 {
		return WebhookResult{}, fmt.Errorf("%w: delivery headers", ErrInvalid)
	}
	var res WebhookResult
	var push github.Push
	if d.Event == "push" {
		if push, err = github.ParsePush(d.Body); err != nil {
			return WebhookResult{}, fmt.Errorf("%w: %v", ErrInvalid, err)
		}
		res.Recorded = push.RepositoryID == b.RepositoryID && push.Ref == "refs/heads/"+b.Branch && !push.Deleted
	}
	err = tenancy.WithTx(sys, s.DB, func(tx pgx.Tx) error {
		ev := audit.Event{Type: "github.delivery", TenantLevel: true, SystemActor: "github", Payload: map[string]any{
			"binding": b.ID, "delivery": strings.ToLower(d.ID), "event": d.Event,
		}}
		if res.Recorded {
			res.Commit = push.After
			ev.Type, ev.Payload["commit_sha"], ev.Payload["repository"] = "github.push", push.After, push.Repository
		}
		if _, err := audit.Append(sys, tx, ev); err != nil {
			return err
		}
		tag, err := tx.Exec(sys, `INSERT INTO surya.github_deliveries (tenant_id, delivery_id, binding_id, event)
			VALUES ($1, $2, $3, $4) ON CONFLICT DO NOTHING`, d.Tenant, strings.ToLower(d.ID), b.ID, d.Event)
		if err != nil {
			return err
		}
		if tag.RowsAffected() == 0 {
			return ErrReplay
		}
		if !res.Recorded {
			return nil
		}
		_, err = tx.Exec(sys, `INSERT INTO surya.github_pushes (tenant_id, binding_id, commit_sha, delivery_id)
			VALUES ($1, $2, $3, $4) ON CONFLICT DO NOTHING`, d.Tenant, b.ID, push.After, strings.ToLower(d.ID))
		return err
	})
	return res, err
}

// Accepted is the result of a bundle upload.
type Accepted struct {
	Digest   string   `json:"digest"`
	Commit   string   `json:"commit_sha"`
	Pack     string   `json:"pack"`
	Deployed *Release `json:"deployed,omitempty"`
}

// Submit accepts a bundle uploaded by the bound release workflow. Both channels must agree:
// the Actions OIDC token must be for this repository, protected branch, workflow and commit,
// and an HMAC-verified push webhook must already have reported the commit. The digest is
// computed here; the stored bundle is immutable and auto-deployed to the entry environment.
func (s *Service) Submit(ctx context.Context, tenant, bindingID, token string, raw []byte) (Accepted, error) {
	sys, b, err := s.lookup(ctx, tenant, bindingID)
	if err != nil {
		return Accepted{}, err
	}
	bun, err := bundle.Decode(raw)
	if err != nil {
		return Accepted{}, fmt.Errorf("%w: %v", ErrInvalid, err)
	}
	claims, err := s.Actions.Verify(ctx, token)
	if err == nil {
		err = claims.Check(b.github(), bun.CommitSHA)
	}
	if err != nil {
		s.reject(sys, b, bun.CommitSHA, err.Error())
		return Accepted{}, ErrUnauthorized
	}
	if bun.RepositoryID != b.RepositoryID || bun.PackPath != b.PackPath {
		return Accepted{}, fmt.Errorf("%w: bundle is not for the bound repository and pack path", ErrInvalid)
	}
	pack, err := bundle.ValidateNew(bun)
	if err != nil { // the full reason is audited; `surya release bundle` shows it locally
		s.reject(sys, b, bun.CommitSHA, err.Error())
		return Accepted{}, fmt.Errorf("%w: the pack failed validation (schemas, references, agent registration or CODEOWNERS coverage)", ErrInvalid)
	}
	canon, err := bun.Encode()
	if err != nil {
		return Accepted{}, fmt.Errorf("%w: %v", ErrInvalid, err)
	}
	acc := Accepted{Digest: bundle.Digest(canon), Commit: bun.CommitSHA, Pack: pack.Name + "@" + pack.Version}
	err = tenancy.WithTx(sys, s.DB, func(tx pgx.Tx) error {
		var seen bool
		if err := tx.QueryRow(sys, `SELECT EXISTS (SELECT 1 FROM surya.github_pushes WHERE binding_id = $1
			AND commit_sha = $2)`, b.ID, bun.CommitSHA).Scan(&seen); err != nil {
			return err
		}
		if !seen {
			return fmt.Errorf("%w: no verified push webhook reported commit %s", ErrGate, bun.CommitSHA)
		}
		var have string
		err := tx.QueryRow(sys, `SELECT digest FROM surya.release_bundles WHERE binding_id = $1 AND commit_sha = $2`,
			b.ID, bun.CommitSHA).Scan(&have)
		switch {
		case err == nil && have == acc.Digest:
			return nil // idempotent retry of the same upload
		case err == nil:
			return fmt.Errorf("%w: commit %s already has bundle %s", ErrConflict, bun.CommitSHA, have)
		case !errors.Is(err, pgx.ErrNoRows):
			return err
		}
		if err := claimNames(sys, tx, pack, bun.RepositoryID); err != nil {
			return err
		}
		if _, err := audit.Append(sys, tx, audit.Event{
			Type: "release.bundle_accepted", TenantLevel: true, SystemActor: "github",
			Payload: map[string]any{
				"binding": b.ID, "digest": acc.Digest, "commit_sha": bun.CommitSHA, "pack": acc.Pack,
				"run_id": claims.RunID, "workflow": claims.JobWorkflowRef, "key_id": s.KeyID,
			},
		}); err != nil {
			return err
		}
		_, err = tx.Exec(sys, `INSERT INTO surya.release_bundles (tenant_id, digest, binding_id, commit_sha, pack_name,
			pack_version, content, key_id, signature, submitted_by) VALUES ($1,$2,$3,$4,$5,$6,$7,$8,$9,$10)`,
			tenant, acc.Digest, b.ID, bun.CommitSHA, pack.Name, pack.Version, canon, s.KeyID,
			bundle.SignKey(s.Key, acc.Digest), "github:"+claims.Repository+"@"+claims.RunID)
		return err
	})
	if err != nil {
		return acc, err
	}
	rel, err := s.deployEntry(systemCtx(ctx, tenant, b.DeployEnvID, b.DeployEnvKind), acc.Digest)
	if err != nil {
		return acc, err
	}
	acc.Deployed = rel
	return acc, nil
}

// reject audits a refused upload for a known binding (repudiation and forensics).
func (s *Service) reject(sys context.Context, b Binding, commit, why string) {
	_ = audit.Recorder{DB: s.DB}.Record(sys, audit.Event{
		Type: "release.bundle_rejected", TenantLevel: true,
		SystemActor: "github", Payload: map[string]any{"binding": b.ID, "commit_sha": commit, "reason": why},
	})
}
