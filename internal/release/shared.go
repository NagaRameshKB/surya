package release

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"slices"

	"github.com/jackc/pgx/v5"

	"github.com/NagaRameshKB/surya/contracts"
	agentreg "github.com/NagaRameshKB/surya/internal/registry/agents"
	"github.com/NagaRameshKB/surya/internal/registry/tools"
	"github.com/NagaRameshKB/surya/internal/tenancy"
)

// Tools of other packs (docs/design/agent-registration.md, section 12). A pack names the
// manifest it was reviewed with; the agents' signed records keep it, and the MCP gateway
// refuses the tool once its owner releases something else under the name.

// Affected is an agent that loses a shared tool when a pack is released.
type Affected struct {
	Agent string `json:"agent"`
	Pack  string `json:"pack"`
	Tool  string `json:"tool"`
}

// shared returns the tools pack requires, or ErrConflict unless each is active here, belongs to
// a pack this release does not replace, and has the manifest that was reviewed.
func (s *Service) shared(ctx context.Context, tx pgx.Tx, pack *openPack, replaces []string) (map[string]tools.Tool, error) {
	out := map[string]tools.Tool{}
	for _, name := range sortedKeys(pack.Requires) {
		t, err := s.Tools.LookupTx(ctx, tx, name)
		switch {
		case errors.Is(err, tools.ErrNotFound), errors.Is(err, tools.ErrQuarantined):
			return nil, fmt.Errorf("%w: the required tool %q is not released here", ErrConflict, name)
		case err != nil:
			return nil, err
		}
		var owner string
		if err := tx.QueryRow(ctx, `SELECT coalesce(pack_name, '') FROM surya.tool_registry WHERE name = $1`, name).Scan(&owner); err != nil {
			return nil, err
		}
		if owner == "" || slices.Contains(replaces, owner) {
			return nil, fmt.Errorf("%w: the required tool %q does not belong to another pack", ErrConflict, name)
		}
		if r := t.Reviewed(); r.Digest != pack.Requires[name] {
			return nil, fmt.Errorf("%w: the required tool %q was reviewed as %s, pack %q has released %s here",
				ErrConflict, name, pack.Requires[name], owner, r.Digest)
		}
		out[name] = t
	}
	return out, nil
}

// withReviewed is an agent document (agent.v1 JSON) that remembers how its shared tools were reviewed.
func withReviewed(doc json.RawMessage, shared map[string]tools.Tool) (json.RawMessage, error) {
	var m map[string]any
	if err := json.Unmarshal(doc, &m); err != nil {
		return nil, err
	}
	bindings, _ := m["tools"].([]any)
	for _, b := range bindings {
		if b, ok := b.(map[string]any); ok {
			name, _ := b["tool"].(string)
			if t, ok := shared[name]; ok {
				b["reviewed"] = t.Reviewed()
			}
		}
	}
	return json.Marshal(m)
}

// affected lists the agents of other packs that lose a tool when pack is released here: its
// owner changed the tool beyond tightening its risk, or dropped it.
func (s *Service) affected(ctx context.Context, tx pgx.Tx, pack *openPack) ([]Affected, error) {
	replaces, err := replaced(ctx, tx, pack)
	if err != nil {
		return nil, err
	}
	rows, err := tx.Query(ctx, `SELECT name FROM surya.tool_registry WHERE pack_name = ANY($1)`, replaces)
	if err != nil {
		return nil, err
	}
	owned, err := pgx.CollectRows(rows, pgx.RowTo[string])
	if err != nil {
		return nil, err
	}
	next := map[string]tools.Tool{}
	for name, doc := range pack.ToolDocs {
		if next[name], err = tools.Parse(doc); err != nil {
			return nil, err
		}
	}
	records, err := (&agentreg.Registry{DB: s.DB, Keys: s.Trusted}).ListTx(ctx, tx)
	if err != nil {
		return nil, err
	}
	out := []Affected{}
	for _, a := range records {
		if !a.Verified || !a.Active || slices.Contains(replaces, a.Pack) {
			continue
		}
		for _, b := range a.Tools {
			if b.Reviewed == nil || !slices.Contains(owned, b.Tool) {
				continue
			}
			if t, ok := next[b.Tool]; !ok || !t.Fits(*b.Reviewed) {
				out = append(out, Affected{Agent: a.Name, Pack: a.Pack, Tool: b.Tool})
			}
		}
	}
	return out, nil
}

// Affected answers, before a promotion or rollback, which agents of other packs would lose a
// tool if digest were released into the caller's environment.
func (s *Service) Affected(ctx context.Context, digest string) ([]Affected, error) {
	if _, err := s.authorize(ctx, "release.read", ""); err != nil {
		return nil, err
	}
	var out []Affected
	err := tenancy.WithTx(ctx, s.DB, func(tx pgx.Tx) error {
		pack, err := s.open(ctx, tx, digest)
		if err != nil {
			return err
		}
		out, err = s.affected(ctx, tx, pack)
		return err
	})
	return out, err
}

// addShared completes pack for an evaluation with the risk of the tools it requires.
func (s *Service) addShared(ctx context.Context, tx pgx.Tx, pack *contracts.Pack) error {
	for name := range pack.Requires {
		t, err := s.Tools.LookupTx(ctx, tx, name)
		if err != nil {
			return fmt.Errorf("%w: the required tool %q is not usable here", ErrGate, name)
		}
		pack.Tools[name] = contracts.ToolSpec{
			Name: t.Name, Server: t.ServerURL, Protocol: t.Protocol, AccessMode: t.AccessMode,
			Destructive: t.Destructive, RequiresHITL: t.RequiresHITL,
		}
	}
	return nil
}
