package audit

import (
	"context"
	"errors"
	"fmt"

	"github.com/jackc/pgx/v5"

	"github.com/NagaRameshKB/surya/internal/telemetry"
	"github.com/NagaRameshKB/surya/internal/tenancy"
)

// EventIDKey is the payload key that names an event for RecordOnce.
const EventIDKey = "event_id"

// RecordOnce appends ev unless the tenant's chain already holds an event of the same type with
// the same payload event_id. It takes the tenant's chain lock (the one surya.audit_chain()
// takes) before it looks, so two replicas retrying the same event cannot both append it. Used
// by the kill switch's halt-audit spool, which delivers at least once
// (docs/design/horizontal-scale.md, section 7). The ledger is never updated or deleted.
func (r Recorder) RecordOnce(ctx context.Context, ev Event) error {
	id, _ := ev.Payload[EventIDKey].(string)
	if id == "" {
		return fmt.Errorf("%w: RecordOnce needs a payload %s", ErrInvalidEvent, EventIDKey)
	}
	p, err := tenancy.From(ctx)
	if err != nil {
		return err
	}
	ev.Payload = telemetry.RedactMap(ev.Payload)
	if ev.Payload[EventIDKey] != id {
		return errors.New("audit: event_id changed by redaction")
	}
	return tenancy.WithTx(ctx, r.DB, func(tx pgx.Tx) error {
		if _, err := tx.Exec(ctx, `SELECT pg_advisory_xact_lock(hashtextextended('surya.audit:' || $1::text, 0))`,
			p.TenantID); err != nil {
			return err
		}
		var seen bool
		if err := tx.QueryRow(ctx, `SELECT EXISTS (SELECT 1 FROM surya.audit_records
			WHERE tenant_id = $1 AND payload::jsonb ? 'event_id'
			  AND payload::jsonb ->> 'event_id' = $2 AND event_type = $3)`,
			p.TenantID, id, ev.Type).Scan(&seen); err != nil {
			return err
		}
		if seen {
			return nil
		}
		_, err := Append(ctx, tx, ev)
		return err
	})
}
