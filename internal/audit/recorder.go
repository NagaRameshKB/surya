package audit

import (
	"context"

	"github.com/jackc/pgx/v5"

	"github.com/NagaRameshKB/surya/internal/telemetry"
	"github.com/NagaRameshKB/surya/internal/tenancy"
)

// Recorder appends one event in its own RLS-scoped transaction. Payload strings are
// PII-redacted before they are hashed into the chain.
type Recorder struct{ DB tenancy.Beginner }

// Record appends ev for the principal in ctx.
func (r Recorder) Record(ctx context.Context, ev Event) error {
	ev.Payload = telemetry.RedactMap(ev.Payload)
	return tenancy.WithTx(ctx, r.DB, func(tx pgx.Tx) error {
		_, err := Append(ctx, tx, ev)
		return err
	})
}
