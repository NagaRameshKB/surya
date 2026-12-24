package killswitch

import (
	"context"
	"crypto/rand"
	"errors"
	"fmt"
	"log/slog"
	"time"

	"github.com/nats-io/nats.go"
	"github.com/nats-io/nats.go/jetstream"
	"google.golang.org/protobuf/proto"

	suryav1 "github.com/NagaRameshKB/surya/gen/go/surya/v1"
	"github.com/NagaRameshKB/surya/internal/audit"
	"github.com/NagaRameshKB/surya/internal/authz"
	"github.com/NagaRameshKB/surya/internal/registry/signing"
	"github.com/NagaRameshKB/surya/internal/tenancy"
)

// Controller errors.
var (
	ErrForbidden   = errors.New("killswitch: forbidden")
	ErrUnavailable = errors.New("killswitch: unavailable")
	ErrBadRequest  = errors.New("killswitch: bad request")
)

// Authorizer is satisfied by *authz.Authorizer.
type Authorizer interface {
	Decide(ctx context.Context, action string, res authz.Resource) (authz.Decision, error)
}

// Auditor is satisfied by audit.Recorder.
type Auditor interface {
	Record(ctx context.Context, ev audit.Event) error
}

// Config configures a Controller. Key is the halt-signing key (Ed25519 or hybrid Ed25519 +
// ML-DSA-65); it lives only in
// processes that host a Controller (surya-agentgw).
type Config struct {
	ID        string // controller id carried in heartbeats
	KeyID     string
	Key       signing.PrivateKey
	Authz     Authorizer
	Audit     Auditor
	Log       *slog.Logger
	Now       func() time.Time
	Replicas  int  // JetStream replicas for the buckets (1 on a single node)
	Bootstrap bool // first install only: write RESUMED when the global key has no history
	// Trusted verifies lift requests written by any controller; defaults to Key's public half.
	Trusted signing.Keyring
	// SpoolKey (the 32-byte KEK) seals the durable halt-audit spool. Without it audit events
	// the ledger refused wait in memory only and are lost if the process restarts first.
	SpoolKey []byte
	// EndRuns ends every open run of an agent and calls halt for each, so that resuming the agent
	// never revives one. Nil: no run registry.
	EndRuns func(ctx context.Context, agent string, halt func(runID string) error) error
}

// Controller issues signed halts and heartbeats. It is the only writer of the halt buckets.
type Controller struct {
	cfg                         Config
	nc                          *nats.Conn
	runs, agents, global, lifts jetstream.KeyValue
	spool                       *spool
}

// Receipt reports whether the audit record of a halt is still pending (decision D1).
type Receipt struct {
	AuditPending bool `json:"audit_pending"`
}

// NewController creates or opens the halt buckets.
func NewController(ctx context.Context, nc *nats.Conn, cfg Config) (*Controller, error) {
	if cfg.Now == nil {
		cfg.Now = time.Now
	}
	if cfg.Log == nil {
		cfg.Log = slog.Default()
	}
	if !cfg.Key.Valid() || cfg.KeyID == "" || cfg.Authz == nil || cfg.Audit == nil {
		return nil, fmt.Errorf("%w: key, key id, authz and audit are required", ErrBadRequest)
	}
	if cfg.Trusted == nil {
		cfg.Trusted = signing.Keyring{cfg.KeyID: cfg.Key.Public()}
	}
	if cfg.Replicas < 1 {
		cfg.Replicas = 1
	}
	js, err := jetstream.New(nc)
	if err != nil {
		return nil, err
	}
	mk := func(name string, ttl time.Duration, hist uint8) (jetstream.KeyValue, error) {
		return js.CreateOrUpdateKeyValue(ctx, jetstream.KeyValueConfig{
			Bucket: name, TTL: ttl, History: hist, Replicas: cfg.Replicas, Storage: jetstream.FileStorage,
		})
	}
	var dur *durable
	if cfg.SpoolKey != nil {
		if dur, err = newDurable(ctx, nc, cfg.SpoolKey, cfg.Replicas); err != nil {
			return nil, err
		}
	} else {
		cfg.Log.Warn("kill-switch audit spool is in memory only (no spool key)")
	}
	c := &Controller{cfg: cfg, nc: nc, spool: newSpool(cfg.Audit, cfg.Log, dur)}
	if dur != nil {
		if err := c.spool.drain(context.WithoutCancel(ctx)); err != nil {
			c.spool.close()
			return nil, err
		}
	}
	if c.runs, err = mk(BucketRuns, 7*24*time.Hour, 1); err != nil {
		return nil, err
	}
	if c.agents, err = mk(BucketAgents, 0, 1); err != nil { // a stop holds until it is resumed
		return nil, err
	}
	if c.global, err = mk(BucketGlobal, 0, 16); err != nil {
		return nil, err
	}
	if c.lifts, err = mk(BucketLifts, 10*time.Minute, 1); err != nil {
		return nil, err
	}
	if cfg.Bootstrap {
		if err := c.bootstrap(ctx); err != nil {
			return nil, err
		}
	}
	return c, nil
}

func (c *Controller) bootstrap(ctx context.Context) error {
	if _, err := c.global.History(ctx, KeyGlobal); !errors.Is(err, jetstream.ErrKeyNotFound) {
		return err // a history exists (or the read failed): never lift a halt by bootstrap
	}
	val, err := c.sign(SignKind, &suryav1.HaltPayload{
		Scope: suryav1.HaltScope_HALT_SCOPE_GLOBAL, Action: suryav1.HaltAction_HALT_ACTION_RESUMED,
		IssuedBy: BootstrapIssue, Reason: "first install", Seq: 1, IssuedAtUnixMs: c.cfg.Now().UnixMilli(),
	})
	if err != nil {
		return err
	}
	if _, err = c.global.Create(ctx, KeyGlobal, val); errors.Is(err, jetstream.ErrKeyExists) {
		return nil
	}
	return err
}

func (c *Controller) sign(kind string, m proto.Message) ([]byte, error) {
	payload, err := proto.MarshalOptions{Deterministic: true}.Marshal(m)
	if err != nil {
		return nil, err
	}
	return proto.Marshal(&suryav1.SignedHalt{
		Payload: payload, KeyId: c.cfg.KeyID, Signature: c.cfg.Key.Sign(kind, payload),
	})
}

func (c *Controller) authorize(ctx context.Context, action string, p tenancy.Principal, requestedBy string) error {
	d, err := c.cfg.Authz.Decide(ctx, action, authz.Resource{
		TenantID: p.TenantID, EnvironmentID: p.EnvironmentID, EnvKind: p.EnvKind, RequestedBy: requestedBy,
	})
	if err != nil {
		return errors.Join(ErrUnavailable, err)
	}
	if !d.Allow {
		return fmt.Errorf("%w: %v", ErrForbidden, d.Reasons)
	}
	return nil
}

// HaltRun halts one run in the caller's tenant and environment (action run.halt).
func (c *Controller) HaltRun(ctx context.Context, runID, reason string) (Receipt, error) {
	p, err := tenancy.From(ctx)
	if err != nil {
		return Receipt{}, errors.Join(ErrForbidden, err)
	}
	if err := c.authorize(ctx, "run.halt", p, ""); err != nil {
		return Receipt{}, err
	}
	return c.haltRun(ctx, p, runID, p.Actor(), reason, "")
}

// SuspendRun is the platform path (governor, sentinel): no authz, a system actor in the audit.
// ctx must carry a principal of the run's tenant and environment.
func (c *Controller) SuspendRun(ctx context.Context, runID, issuer, reason string) (Receipt, error) {
	p, err := tenancy.From(ctx)
	if err != nil {
		return Receipt{}, err
	}
	return c.haltRun(ctx, p, runID, issuer, reason, issuer)
}

func (c *Controller) haltRun(ctx context.Context, p tenancy.Principal, runID, issuer, reason, system string) (Receipt, error) {
	key := RunKey(p.TenantID, p.EnvironmentID, runID)
	if !uuidOK(runID) || key == "" {
		return Receipt{}, fmt.Errorf("%w: run id must be a UUID", ErrBadRequest)
	}
	pl := &suryav1.HaltPayload{
		Scope: suryav1.HaltScope_HALT_SCOPE_RUN, Action: suryav1.HaltAction_HALT_ACTION_HALT,
		TenantId: p.TenantID, EnvironmentId: p.EnvironmentID, EnvKind: p.EnvKind, RunId: runID, Reason: reason, IssuedBy: issuer,
		IssuedAtUnixMs: c.cfg.Now().UnixMilli(), Seq: 1,
	}
	rc := c.auditFirst(ctx, audit.Event{Type: "killswitch.halt", SystemActor: system, Payload: map[string]any{
		"scope": "run", "run_id": runID, "reason": reason, "issued_by": issuer,
	}})
	val, err := c.sign(SignKind, pl)
	if err != nil {
		return rc, err
	}
	if _, err := c.runs.Create(ctx, key, val); err != nil && !errors.Is(err, jetstream.ErrKeyExists) {
		return rc, errors.Join(ErrUnavailable, err)
	}
	return rc, nil
}

// auditFirst appends ev before the halt is written. A halt is the safe direction, so an audit
// failure never blocks it: the event is spooled and retried (decision D1). Every event gets an
// event_id first, so a retry never duplicates an append that committed but timed out, and the
// halt's own time, since the ledger's occurred_at is the append time.
func (c *Controller) auditFirst(ctx context.Context, ev audit.Event) Receipt {
	ev.Payload[audit.EventIDKey] = newEventID()
	ev.Payload["issued_at"] = c.cfg.Now().UTC().Format(time.RFC3339Nano)
	actx, cancel := context.WithTimeout(context.WithoutCancel(ctx), 500*time.Millisecond)
	defer cancel()
	if err := c.cfg.Audit.Record(actx, ev); err != nil {
		c.cfg.Log.Error("kill-switch audit failed; halting anyway and spooling", "type", ev.Type, "err", err.Error())
		c.spool.add(context.WithoutCancel(ctx), ev)
		return Receipt{AuditPending: true}
	}
	return Receipt{}
}

// Heartbeat publishes a signed heartbeat every interval until ctx ends.
func (c *Controller) Heartbeat(ctx context.Context, interval time.Duration) {
	t := time.NewTicker(interval)
	defer t.Stop()
	var seq uint64
	for {
		seq++
		if val, err := c.sign(SignKindBeat, &suryav1.Heartbeat{
			Controller: c.cfg.ID, IssuedAtUnixMs: c.cfg.Now().UnixMilli(), Seq: seq,
		}); err == nil {
			_ = c.nc.Publish(SubjectBeat, val)
		}
		select {
		case <-ctx.Done():
			return
		case <-t.C:
		}
	}
}

// newEventID returns a random UUID v4.
func newEventID() string {
	var b [16]byte
	_, _ = rand.Read(b[:])
	b[6] = b[6]&0x0f | 0x40
	b[8] = b[8]&0x3f | 0x80
	return fmt.Sprintf("%x-%x-%x-%x-%x", b[0:4], b[4:6], b[6:8], b[8:10], b[10:])
}

// Close stops the audit spool retry loop and its drain.
func (c *Controller) Close() { c.spool.close() }
