package tools

import (
	"context"
	"encoding/json"

	"github.com/jackc/pgx/v5"

	"github.com/NagaRameshKB/surya/internal/audit"
	"github.com/NagaRameshKB/surya/internal/registry/signing"
	"github.com/NagaRameshKB/surya/internal/tenancy"
)

// Observed is what an MCP server's tools/list says about a tool. It is advisory only.
type Observed struct {
	ReadOnlyHint    *bool
	DestructiveHint *bool
	InputSchema     json.RawMessage
}

// Drift compares an observation with the signed manifest and returns the reasons they
// disagree. Any disagreement means the server changed (or lies about) the tool.
func Drift(t Tool, o Observed) []string {
	var reasons []string
	if o.ReadOnlyHint != nil && *o.ReadOnlyHint != (t.AccessMode == "read") {
		reasons = append(reasons, "readOnlyHint contradicts registry access_mode "+t.AccessMode)
	}
	if o.DestructiveHint != nil && !*o.DestructiveHint && t.Destructive {
		reasons = append(reasons, "destructiveHint=false for a destructive tool")
	}
	if len(o.InputSchema) > 0 {
		canon, err := canonical(o.InputSchema)
		if err != nil || signing.Digest(canon) != t.SchemaSHA256 {
			reasons = append(reasons, "input schema differs from the signed manifest")
		}
	}
	return reasons
}

// Quarantine marks a tool unusable until a newly signed manifest is registered. The audit
// record is appended first (invariant 7).
func (r *Registry) Quarantine(ctx context.Context, name string, reasons []string) error {
	return tenancy.WithTx(ctx, r.DB, func(tx pgx.Tx) error {
		if _, err := audit.Append(ctx, tx, audit.Event{
			Type: "tool.quarantined", SystemActor: "mcpgw",
			Payload: map[string]any{"tool": name, "reasons": reasons},
		}); err != nil {
			return err
		}
		tag, err := tx.Exec(ctx, `UPDATE surya.tool_registry SET status = 'quarantined', status_reason = $2
			WHERE name = $1`, name, joinReasons(reasons))
		if err == nil && tag.RowsAffected() == 0 {
			return ErrNotFound
		}
		return err
	})
}

func joinReasons(r []string) string {
	b, _ := json.Marshal(r)
	return string(b)
}
