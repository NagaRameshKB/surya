package prompts

import (
	"context"
	"crypto/ed25519"
	"errors"
	"fmt"
	"regexp"

	"github.com/jackc/pgx/v5"

	"github.com/NagaRameshKB/surya/internal/audit"
	"github.com/NagaRameshKB/surya/internal/registry/signing"
	"github.com/NagaRameshKB/surya/internal/tenancy"
)

// Errors.
var (
	ErrNotDeployed = errors.New("prompts: agent has no deployment in this environment")
	ErrUnverified  = errors.New("prompts: prompt failed verification")
	ErrInvalid     = errors.New("prompts: invalid record")
	ErrExists      = errors.New("prompts: a different prompt is already registered for this commit")
)

var (
	agentRE  = regexp.MustCompile(`^[a-z0-9][a-z0-9-]{0,62}$`)
	commitRE = regexp.MustCompile(`^([0-9a-f]{40}|[0-9a-f]{64})$`)
)

// Prompt is a verified system prompt.
type Prompt struct {
	Agent     string
	CommitSHA string
	Text      string
	SHA256    string
}

// Registry stores and verifies prompts under RLS.
type Registry struct {
	DB   tenancy.Beginner
	Keys signing.Keyring
}

// payload binds the signature to the agent, the commit and the text hash.
func payload(agent, commit, textSHA string) []byte {
	return []byte(agent + "\n" + commit + "\n" + textSHA)
}

// Sign produces the publisher signature for a prompt (used by the release tooling and tests).
func Sign(priv ed25519.PrivateKey, agent, commit, text string) []byte {
	return SignKey(signing.Ed25519Private(priv), agent, commit, text)
}

// SignKey is Sign for any signing algorithm (Ed25519 or hybrid).
func SignKey(k signing.PrivateKey, agent, commit, text string) []byte {
	return k.Sign("prompt", payload(agent, commit, signing.Digest([]byte(text))))
}

// Register verifies and stores a prompt. Records are immutable: registering the same
// (agent, commit) again succeeds only for byte-identical text.
func (r *Registry) Register(ctx context.Context, agent, commit, text, keyID string, sig []byte) (Prompt, error) {
	var p Prompt
	err := tenancy.WithTx(ctx, r.DB, func(tx pgx.Tx) error {
		var err error
		p, err = r.RegisterTx(ctx, tx, agent, commit, text, keyID, sig)
		return err
	})
	return p, err
}

// RegisterTx is Register inside the caller's transaction (M5 release materialization).
func (r *Registry) RegisterTx(ctx context.Context, tx pgx.Tx, agent, commit, text, keyID string, sig []byte) (Prompt, error) {
	if !agentRE.MatchString(agent) || !commitRE.MatchString(commit) || text == "" {
		return Prompt{}, ErrInvalid
	}
	p := Prompt{Agent: agent, CommitSHA: commit, Text: text, SHA256: signing.Digest([]byte(text))}
	if err := r.Keys.Verify(keyID, "prompt", payload(agent, commit, p.SHA256), sig); err != nil {
		return Prompt{}, err
	}
	var have string
	err := tx.QueryRow(ctx, `SELECT prompt_sha256 FROM surya.prompt_registry
		WHERE agent = $1 AND commit_sha = $2`, agent, commit).Scan(&have)
	switch {
	case err == nil && have == p.SHA256:
		return p, nil
	case err == nil:
		return Prompt{}, ErrExists
	case !errors.Is(err, pgx.ErrNoRows):
		return Prompt{}, err
	}
	if _, err := audit.Append(ctx, tx, audit.Event{Type: "prompt.registered", Payload: map[string]any{
		"agent": agent, "commit_sha": commit, "prompt_sha256": p.SHA256, "key_id": keyID,
	}}); err != nil {
		return Prompt{}, err
	}
	pr, err := tenancy.From(ctx)
	if err != nil {
		return Prompt{}, err
	}
	_, err = tx.Exec(ctx, `INSERT INTO surya.prompt_registry (tenant_id, environment_id, agent,
		commit_sha, prompt_text, prompt_sha256, key_id, signature) VALUES ($1,$2,$3,$4,$5,$6,$7,$8)`,
		pr.TenantID, pr.EnvironmentID, agent, commit, text, p.SHA256, keyID, sig)
	return p, err
}

// Load resolves the agent's current deployment in the caller's environment and returns its
// verified prompt. Every failure after the deployment is found is audited.
func (r *Registry) Load(ctx context.Context, agent string) (Prompt, error) {
	if !agentRE.MatchString(agent) {
		return Prompt{}, ErrInvalid
	}
	var p Prompt
	var reason string
	err := tenancy.WithTx(ctx, r.DB, func(tx pgx.Tx) error {
		var deployed string
		err := tx.QueryRow(ctx, `SELECT commit_sha, prompt_sha256 FROM surya.agent_deployments
			WHERE agent = $1 ORDER BY deployed_at DESC, commit_sha LIMIT 1`, agent).Scan(&p.CommitSHA, &deployed)
		if errors.Is(err, pgx.ErrNoRows) {
			return ErrNotDeployed
		} else if err != nil {
			return err
		}
		var stored, keyID string
		var sig []byte
		err = tx.QueryRow(ctx, `SELECT prompt_text, prompt_sha256, key_id, signature FROM surya.prompt_registry
			WHERE agent = $1 AND commit_sha = $2`, agent, p.CommitSHA).Scan(&p.Text, &stored, &keyID, &sig)
		if errors.Is(err, pgx.ErrNoRows) {
			reason = "prompt not registered for deployed commit"
			return ErrUnverified
		} else if err != nil {
			return err
		}
		p.Agent, p.SHA256 = agent, signing.Digest([]byte(p.Text))
		switch {
		case p.SHA256 != stored:
			reason = "text does not match stored hash"
		case p.SHA256 != deployed:
			reason = "text does not match deployment hash"
		case r.Keys.Verify(keyID, "prompt", payload(agent, p.CommitSHA, p.SHA256), sig) != nil:
			reason = "signature invalid or key not trusted"
		default:
			return nil
		}
		return ErrUnverified
	})
	if errors.Is(err, ErrUnverified) {
		r.recordFailure(ctx, agent, p.CommitSHA, reason)
		return Prompt{}, fmt.Errorf("%w: %s", ErrUnverified, reason)
	}
	if err != nil {
		return Prompt{}, err
	}
	return p, nil
}

// recordFailure audits a failed verification in its own transaction (the load already
// failed closed; an audit failure here cannot turn it into a success).
func (r *Registry) recordFailure(ctx context.Context, agent, commit, reason string) {
	bg := context.WithoutCancel(ctx)
	_ = tenancy.WithTx(bg, r.DB, func(tx pgx.Tx) error {
		_, err := audit.Append(bg, tx, audit.Event{
			Type: "prompt.verify_failed", SystemActor: "prompts",
			Payload: map[string]any{"agent": agent, "commit_sha": commit, "reason": reason},
		})
		return err
	})
}
