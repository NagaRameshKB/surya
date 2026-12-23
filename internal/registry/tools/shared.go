package tools

import (
	"context"
	"encoding/json"
	"fmt"

	"github.com/jackc/pgx/v5"

	"github.com/NagaRameshKB/surya/contracts"
	"github.com/NagaRameshKB/surya/internal/audit"
	"github.com/NagaRameshKB/surya/internal/registry/signing"
)

// A tool of another pack is used under the manifest it was reviewed with (domainpack.v1
// "requires", docs/design/agent-registration.md, section 12).

// riskFields are the manifest fields a later release may tighten without a new review.
var riskFields = []string{"access_mode", "destructive", "requires_hitl"}

// interfaceDigest covers everything in a canonical manifest but its risk: what the tool does,
// where it runs and what it takes.
func interfaceDigest(canon []byte) string {
	var m map[string]any
	if json.Unmarshal(canon, &m) != nil {
		return ""
	}
	for _, f := range riskFields {
		delete(m, f)
	}
	s, err := audit.Canonical(m)
	if err != nil {
		return ""
	}
	return signing.Digest([]byte(s))
}

// Reviewed is what the record of an agent that uses t from another pack remembers of it.
func (t Tool) Reviewed() contracts.ReviewedTool {
	return contracts.ReviewedTool{
		Digest: "sha256:" + t.Digest, InterfaceSHA256: t.interfaceSHA256,
		AccessMode: t.AccessMode, Destructive: t.Destructive, RequiresHITL: t.RequiresHITL,
	}
}

// Fits reports whether t is still the reviewed tool: the same but for a risk class that is at
// least as strict.
func (t Tool) Fits(r contracts.ReviewedTool) bool {
	return r.InterfaceSHA256 != "" && t.interfaceSHA256 == r.InterfaceSHA256 &&
		(t.AccessMode == r.AccessMode || r.AccessMode == "read") &&
		(t.Destructive || !r.Destructive) && (t.RequiresHITL || !r.RequiresHITL)
}

// Parse reads a manifest (JSON) that is already validated and not yet signed.
func Parse(manifestJSON []byte) (Tool, error) {
	canon, err := canonical(manifestJSON)
	if err != nil {
		return Tool{}, fmt.Errorf("%w: %v", ErrInvalid, err)
	}
	return fromManifest(canon), nil
}

// LookupTx is Lookup inside the caller's transaction.
func (r *Registry) LookupTx(ctx context.Context, tx pgx.Tx, name string) (Tool, error) {
	t, err := r.scan(tx.QueryRow(ctx, selectTool+` WHERE name = $1`, name))
	if err == nil && t.Quarantined {
		return t, ErrQuarantined
	}
	return t, err
}
