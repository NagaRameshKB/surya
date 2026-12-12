package audit

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"strings"

	"github.com/jackc/pgx/v5"

	"github.com/NagaRameshKB/surya/internal/tenancy"
)

// Event is what a caller asks to record. Tenant, environment, actor, time, seq and hashes are
// never caller-controlled: they come from the verified principal and the database.
type Event struct {
	Type string
	// TenantLevel records the event without an environment (e.g. tenant configuration).
	TenantLevel bool
	// SystemActor, when set, records "system:<SystemActor>" instead of the principal; used by
	// platform components (kill switch, governor) acting on a tenant's behalf.
	SystemActor string
	Payload     map[string]any
}

// ErrInvalidEvent is returned for events that cannot be recorded.
var ErrInvalidEvent = errors.New("audit: invalid event")

// Canonical encodes v deterministically: sorted object keys, no insignificant whitespace,
// no HTML escaping. The hash covers the stored bytes, so this exists for reproducibility.
func Canonical(v any) (string, error) {
	var buf bytes.Buffer
	enc := json.NewEncoder(&buf)
	enc.SetEscapeHTML(false)
	if err := enc.Encode(v); err != nil {
		return "", err
	}
	return strings.TrimSuffix(buf.String(), "\n"), nil
}

// Append records ev inside tx (which must have been opened with tenancy.WithTx) and returns
// the stored link. Callers perform the governed action only after Append succeeds.
func Append(ctx context.Context, tx pgx.Tx, ev Event) (Record, error) {
	p, err := tenancy.From(ctx)
	if err != nil {
		return Record{}, err
	}
	if ev.Type == "" {
		return Record{}, fmt.Errorf("%w: empty type", ErrInvalidEvent)
	}
	actor := p.Actor()
	if ev.SystemActor != "" {
		actor = "system:" + ev.SystemActor
	}
	if ev.Payload == nil {
		ev.Payload = map[string]any{}
	}
	payload, err := Canonical(ev.Payload)
	if err != nil {
		return Record{}, fmt.Errorf("%w: payload: %v", ErrInvalidEvent, err)
	}
	var env *string
	if !ev.TenantLevel {
		env = &p.EnvironmentID
	}
	r := Record{TenantID: p.TenantID, EventType: ev.Type, Actor: actor, Payload: payload}
	var envOut *string
	err = tx.QueryRow(ctx, `
		INSERT INTO surya.audit_records (tenant_id, seq, environment_id, occurred_at, event_type,
		                                 actor, payload, prev_hash, hash)
		VALUES ($1, 0, $2, now(), $3, $4, $5, '', '')
		RETURNING seq, environment_id::text, occurred_at, prev_hash, hash`,
		p.TenantID, env, ev.Type, actor, payload,
	).Scan(&r.Seq, &envOut, &r.OccurredAt, &r.PrevHash, &r.Hash)
	if err != nil {
		return Record{}, fmt.Errorf("audit: append: %w", err)
	}
	if envOut != nil {
		r.EnvironmentID = *envOut
	}
	return r, nil
}

// ReadChain streams tenant's records in seq order to fn. It sets only the tenant scope, for
// use by the surya_auditor role, which can read but never write.
func ReadChain(ctx context.Context, db tenancy.Beginner, tenantID string, fn func(Record) error) error {
	tx, err := db.Begin(ctx)
	if err != nil {
		return err
	}
	defer func() { _ = tx.Rollback(ctx) }()
	if _, err := tx.Exec(ctx, `SELECT set_config('surya.tenant_id', $1, true)`, tenantID); err != nil {
		return err
	}
	rows, err := tx.Query(ctx, `
		SELECT tenant_id::text, seq, COALESCE(environment_id::text, ''), occurred_at, event_type,
		       actor, payload, prev_hash, hash
		FROM surya.audit_records WHERE tenant_id = $1 ORDER BY seq`, tenantID)
	if err != nil {
		return err
	}
	defer rows.Close()
	for rows.Next() {
		var r Record
		if err := rows.Scan(&r.TenantID, &r.Seq, &r.EnvironmentID, &r.OccurredAt, &r.EventType,
			&r.Actor, &r.Payload, &r.PrevHash, &r.Hash); err != nil {
			return err
		}
		if err := fn(r); err != nil {
			return err
		}
	}
	return rows.Err()
}
