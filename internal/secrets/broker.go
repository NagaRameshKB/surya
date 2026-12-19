package secrets

import (
	"context"
	"crypto/rand"
	"crypto/sha256"
	"encoding/hex"
	"fmt"
	"sync"
	"time"

	"github.com/jackc/pgx/v5"

	"github.com/NagaRameshKB/surya/internal/audit"
	"github.com/NagaRameshKB/surya/internal/tenancy"
)

type backendKey struct{ tenant, env, name string }

// EnvironmentBackend is the Backend name of a request that leases from whatever backend the
// caller's environment names (Rule 26, M6).
const EnvironmentBackend = "environment"

// Broker issues and revokes leases. It is safe for concurrent use.
type Broker struct {
	db       tenancy.Beginner
	now      func() time.Time
	mu       sync.RWMutex
	backends map[backendKey]Backend
	shared   map[string]Backend

	// EnvBackend returns the secret backend an environment is bound to (envmgr settings).
	// When set, a lease is only issued from that backend: any other name is refused and
	// audited, and a lookup failure refuses (fail closed).
	EnvBackend func(ctx context.Context, tenantID, envID string) (string, error)

	// Sealer seals backend revocation handles (Credential.Handle) into the lease row, so any
	// replica, or this one after a restart, can revoke early. Without it a backend that
	// returns a handle is refused (fail closed): its credential could not be revoked.
	Sealer *Sealer
}

// NewBroker creates a broker writing lease metadata and audit records through db.
func NewBroker(db tenancy.Beginner) *Broker {
	return &Broker{db: db, now: time.Now, backends: map[backendKey]Backend{}}
}

// Register binds a backend to exactly one (tenant, environment). There is no wildcard.
func (b *Broker) Register(tenantID, environmentID, name string, be Backend) {
	b.mu.Lock()
	defer b.mu.Unlock()
	b.backends[backendKey{tenantID, environmentID, name}] = be
}

// RegisterShared makes a platform-defined backend available to every environment whose
// secret_backend names it. Grants still carry the caller's tenant and environment.
func (b *Broker) RegisterShared(name string, be Backend) {
	b.mu.Lock()
	defer b.mu.Unlock()
	if b.shared == nil {
		b.shared = map[string]Backend{}
	}
	b.shared[name] = be
}

func (b *Broker) backend(p tenancy.Principal, name string) (Backend, error) {
	b.mu.RLock()
	defer b.mu.RUnlock()
	be, ok := b.backends[backendKey{p.TenantID, p.EnvironmentID, name}]
	if !ok {
		be, ok = b.shared[name]
	}
	if !ok {
		return nil, fmt.Errorf("%w: %q in environment %s", ErrNoBackend, name, p.EnvironmentID)
	}
	return be, nil
}

// Issue audits the request, mints a credential, records the lease and returns it. If recording
// fails after minting, the credential is revoked before returning the error.
func (b *Broker) Issue(ctx context.Context, req Request) (Lease, error) {
	p, err := tenancy.From(ctx)
	if err != nil {
		return Lease{}, err
	}
	if req.EnvironmentID != "" && req.EnvironmentID != p.EnvironmentID {
		return Lease{}, fmt.Errorf("%w: environment %s", ErrScope, req.EnvironmentID)
	}
	if req.TaskID == "" || req.Tool == "" || req.Target == "" || req.Backend == "" {
		return Lease{}, fmt.Errorf("%w: task, tool, target and backend are required", ErrBadRequest)
	}
	if req.Backend, err = b.envBackend(ctx, p, req); err != nil {
		return Lease{}, err
	}
	be, err := b.backend(p, req.Backend)
	if err != nil {
		return Lease{}, err
	}
	issued := b.now().UTC().Truncate(time.Microsecond)
	g := Grant{
		LeaseID: newUUID(), TenantID: p.TenantID, EnvironmentID: p.EnvironmentID,
		TaskID: req.TaskID, Tool: req.Tool, Target: req.Target,
		ExpiresAt: issued.Add(ClampTTL(req.TTL)),
	}
	if err := b.record(ctx, "secret.lease.requested", g, req.Backend); err != nil {
		return Lease{}, err
	}
	cred, err := be.Issue(ctx, g)
	if err != nil {
		_ = b.record(ctx, "secret.lease.failed", g, req.Backend)
		return Lease{}, fmt.Errorf("%w: %v", ErrBackend, err)
	}
	g.Handle, cred.Handle = cred.Handle, nil
	sealed, err := b.sealHandle(g, req.Backend)
	if err == nil {
		err = tenancy.WithTx(ctx, b.db, func(tx pgx.Tx) error {
			sum := sha256.Sum256([]byte(cred.Secret))
			_, err := tx.Exec(ctx, `
				INSERT INTO surya.secret_leases (tenant_id, environment_id, id, lease_digest, task_id,
				  tool, target, backend, issued_at, expires_at, revocation_handle)
				VALUES ($1, $2, $3, $4, $5, $6, $7, $8, $9, $10, $11)`,
				g.TenantID, g.EnvironmentID, g.LeaseID, hex.EncodeToString(sum[:]), g.TaskID,
				g.Tool, g.Target, req.Backend, issued, g.ExpiresAt, sealed)
			if err != nil {
				return err
			}
			_, err = audit.Append(ctx, tx, leaseEvent("secret.lease.issued", g, req.Backend))
			return err
		})
	}
	if err != nil {
		_ = be.Revoke(context.WithoutCancel(ctx), g)
		return Lease{}, fmt.Errorf("secrets: record lease (credential revoked): %w", err)
	}
	return Lease{
		ID: g.LeaseID, Backend: req.Backend, TaskID: g.TaskID, Tool: g.Tool,
		Target: g.Target, IssuedAt: issued, ExpiresAt: g.ExpiresAt, Credential: cred,
	}, nil
}

// sealHandle seals g.Handle for the lease row; nil when the backend returned none.
func (b *Broker) sealHandle(g Grant, backend string) ([]byte, error) {
	if len(g.Handle) == 0 {
		return nil, nil
	}
	if b.Sealer == nil {
		return nil, fmt.Errorf("%w: backend %q returned one but no sealer is configured", ErrSeal, backend)
	}
	return b.Sealer.seal(g, backend, g.Handle)
}

// envBackend applies the environment's backend binding to req.
func (b *Broker) envBackend(ctx context.Context, p tenancy.Principal, req Request) (string, error) {
	if b.EnvBackend == nil {
		if req.Backend == EnvironmentBackend {
			return "", fmt.Errorf("%w: environment backends are not configured", ErrNoBackend)
		}
		return req.Backend, nil
	}
	want, err := b.EnvBackend(ctx, p.TenantID, p.EnvironmentID)
	if err != nil {
		return "", fmt.Errorf("%w: environment backend: %v", ErrNoBackend, err)
	}
	if req.Backend == EnvironmentBackend || req.Backend == want {
		return want, nil
	}
	g := Grant{TenantID: p.TenantID, EnvironmentID: p.EnvironmentID, TaskID: req.TaskID, Tool: req.Tool, Target: req.Target}
	if err := b.record(ctx, "secret.lease.refused", g, req.Backend); err != nil {
		return "", err
	}
	return "", fmt.Errorf("%w: backend %q is not this environment's (%q)", ErrScope, req.Backend, want)
}

func (b *Broker) record(ctx context.Context, typ string, g Grant, backend string) error {
	return tenancy.WithTx(ctx, b.db, func(tx pgx.Tx) error {
		_, err := audit.Append(ctx, tx, leaseEvent(typ, g, backend))
		return err
	})
}

func leaseEvent(typ string, g Grant, backend string) audit.Event {
	return audit.Event{Type: typ, Payload: map[string]any{
		"lease_id": g.LeaseID, "task_id": g.TaskID, "tool": g.Tool, "target": g.Target,
		"backend": backend, "expires_at": g.ExpiresAt.Format(time.RFC3339Nano),
	}}
}

func newUUID() string {
	var u [16]byte
	if _, err := rand.Read(u[:]); err != nil {
		panic(fmt.Sprintf("secrets: crypto/rand failed: %v", err))
	}
	u[6] = (u[6] & 0x0f) | 0x40
	u[8] = (u[8] & 0x3f) | 0x80
	h := hex.EncodeToString(u[:])
	return h[0:8] + "-" + h[8:12] + "-" + h[12:16] + "-" + h[16:20] + "-" + h[20:32]
}
