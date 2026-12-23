// Package agents is the signed registry of agents: one reviewed record (owner, purpose, tools,
// budget, limits) per agent and environment, written only by a release and verified on every
// read (docs/design/agent-registration.md, section 4).
package agents

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"strings"
	"time"

	"github.com/jackc/pgx/v5"

	"github.com/NagaRameshKB/surya/contracts"
	"github.com/NagaRameshKB/surya/internal/audit"
	"github.com/NagaRameshKB/surya/internal/registry/signing"
	"github.com/NagaRameshKB/surya/internal/tenancy"
)

// ErrInvalid reports a record that does not match agent.v1.
var ErrInvalid = errors.New("agents: invalid record")

// signingKind separates agent records from every other thing the release key signs.
const signingKind = "agent"

// Source is where a record came from; the signature covers it.
type Source struct {
	Pack         string
	CommitSHA    string
	BundleDigest string
}

// Agent is one registered agent of the caller's environment.
type Agent struct {
	contracts.AgentSpec
	Source
	Active       bool
	Verified     bool // false: the stored row was edited; only Name is set
	RegisteredAt time.Time
}

// Registry stores agent records under RLS.
type Registry struct {
	DB   tenancy.Beginner
	Keys signing.Keyring
}

// payload binds the record to its tenant, environment, pack, commit and bundle, so a row
// copied from elsewhere does not verify.
func payload(p tenancy.Principal, src Source, record string) []byte {
	return []byte(strings.Join([]string{
		p.TenantID, p.EnvironmentID, src.Pack, src.CommitSHA, src.BundleDigest, record,
	}, "\n"))
}

// RegisterTx signs doc (an agent.v1 document as JSON) with key and makes it the agent's active
// record in the caller's environment. tx must come from tenancy.WithTx.
func (r *Registry) RegisterTx(ctx context.Context, tx pgx.Tx, doc []byte, src Source, keyID string, key signing.PrivateKey) error {
	p, err := tenancy.From(ctx)
	if err != nil {
		return err
	}
	var v any
	if err := json.Unmarshal(doc, &v); err != nil {
		return fmt.Errorf("%w: %v", ErrInvalid, err)
	}
	if err := contracts.Validate(contracts.SchemaAgent, v); err != nil {
		return fmt.Errorf("%w: %v", ErrInvalid, err)
	}
	record, err := audit.Canonical(v)
	if err != nil {
		return fmt.Errorf("%w: %v", ErrInvalid, err)
	}
	msg := payload(p, src, record)
	sig := key.Sign(signingKind, msg)
	if err := r.Keys.Verify(keyID, signingKind, msg, sig); err != nil {
		return err // a record nobody could read back is never stored
	}
	var a contracts.AgentSpec
	if err := json.Unmarshal([]byte(record), &a); err != nil {
		return fmt.Errorf("%w: %v", ErrInvalid, err)
	}
	if _, err := audit.Append(ctx, tx, audit.Event{Type: "agent.registered", Payload: map[string]any{
		"agent": a.Name, "pack": src.Pack, "commit_sha": src.CommitSHA, "record_sha256": signing.Digest([]byte(record)),
		"key_id": keyID, "external": a.External(), "missing": a.Missing(),
	}}); err != nil {
		return err
	}
	_, err = tx.Exec(ctx, `INSERT INTO surya.agent_registry (tenant_id, environment_id, name, pack_name, commit_sha,
		bundle_digest, record, key_id, signature) VALUES ($1, $2, $3, $4, $5, $6, $7, $8, $9)
		ON CONFLICT (tenant_id, environment_id, name) DO UPDATE SET pack_name = EXCLUDED.pack_name,
		  commit_sha = EXCLUDED.commit_sha, bundle_digest = EXCLUDED.bundle_digest, record = EXCLUDED.record,
		  key_id = EXCLUDED.key_id, signature = EXCLUDED.signature, status = 'active', registered_at = clock_timestamp()`,
		p.TenantID, p.EnvironmentID, a.Name, src.Pack, src.CommitSHA, src.BundleDigest, record, keyID, sig)
	return err
}

// List returns the environment's records ordered by name, retired ones included. A row whose
// signature does not verify is listed by name with Verified false and none of its content.
func (r *Registry) List(ctx context.Context) ([]Agent, error) {
	var out []Agent
	err := tenancy.WithTx(ctx, r.DB, func(tx pgx.Tx) error {
		var err error
		out, err = r.ListTx(ctx, tx)
		return err
	})
	return out, err
}

// ListTx is List inside the caller's transaction.
func (r *Registry) ListTx(ctx context.Context, tx pgx.Tx) ([]Agent, error) {
	p, err := tenancy.From(ctx)
	if err != nil {
		return nil, err
	}
	rows, err := tx.Query(ctx, selectAgent+` ORDER BY name`)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	out := []Agent{}
	for rows.Next() {
		a, err := r.scan(p, rows)
		if err != nil {
			return nil, err
		}
		out = append(out, a)
	}
	return out, rows.Err()
}

const selectAgent = `SELECT name, pack_name, commit_sha, bundle_digest, record, key_id, signature,
	status = 'active', registered_at FROM surya.agent_registry`

// scan reads one selectAgent row and verifies it.
func (r *Registry) scan(p tenancy.Principal, row pgx.Row) (Agent, error) {
	var a Agent
	var name, record, keyID string
	var sig []byte
	if err := row.Scan(&name, &a.Pack, &a.CommitSHA, &a.BundleDigest, &record, &keyID, &sig,
		&a.Active, &a.RegisteredAt); err != nil {
		return Agent{}, err
	}
	err := r.Keys.Verify(keyID, signingKind, payload(p, a.Source, record), sig)
	if err == nil {
		err = json.Unmarshal([]byte(record), &a.AgentSpec)
	}
	if a.Verified = err == nil && a.Name == name; !a.Verified {
		a = Agent{AgentSpec: contracts.AgentSpec{Name: name}}
	}
	return a, nil
}

// Registered reports whether a is in force: verified, in its pack's current release, complete.
func (a Agent) Registered() bool { return a.Verified && a.Active && len(a.Missing()) == 0 }
