package tools

import (
	"context"
	"crypto/ed25519"
	"encoding/json"
	"errors"
	"fmt"
	"strings"

	"github.com/jackc/pgx/v5"

	"github.com/NagaRameshKB/surya/contracts"
	"github.com/NagaRameshKB/surya/internal/audit"
	"github.com/NagaRameshKB/surya/internal/registry/signing"
	"github.com/NagaRameshKB/surya/internal/tenancy"
)

// Tool is the registry's authoritative view of one tool in the caller's environment.
type Tool struct {
	Name         string
	Server       string // logical server, the part of Name before "/"
	ServerURL    string
	Description  string
	AccessMode   string
	Destructive  bool
	RequiresHITL bool
	InputSchema  json.RawMessage
	SchemaSHA256 string
	EgressAllow  []string // host:port pairs the sandbox may reach for this tool
	Quarantined  bool
	Digest       string // of the canonical manifest
	// A2A peers (M5): protocol "a2a", the pinned Agent Card keys and the token-exchange audience.
	Protocol string
	CardKeys map[string]string
	Audience string

	interfaceSHA256 string // see Reviewed
}

// Gated reports whether a call needs a human approval (invariant 5).
func (t Tool) Gated() bool { return t.AccessMode != "read" || t.Destructive || t.RequiresHITL }

// Errors.
var (
	ErrNotFound    = errors.New("tools: not registered")
	ErrQuarantined = errors.New("tools: quarantined")
	ErrInvalid     = errors.New("tools: invalid manifest")
)

// Registry stores verified manifests under RLS.
type Registry struct {
	DB   tenancy.Beginner
	Keys signing.Keyring
}

type manifest struct {
	Name         string            `json:"name"`
	Server       string            `json:"server"`
	Description  string            `json:"description"`
	AccessMode   string            `json:"access_mode"`
	Destructive  bool              `json:"destructive"`
	RequiresHITL bool              `json:"requires_hitl"`
	InputSchema  json.RawMessage   `json:"input_schema"`
	EgressAllow  []string          `json:"egress_allow"`
	Protocol     string            `json:"protocol"`
	CardKeys     map[string]string `json:"card_keys"`
	Audience     string            `json:"audience"`
}

// canonical returns the deterministic encoding of any JSON document.
func canonical(raw []byte) ([]byte, error) {
	var v any
	if err := json.Unmarshal(raw, &v); err != nil {
		return nil, err
	}
	s, err := audit.Canonical(v)
	return []byte(s), err
}

// SignManifest signs the canonical form of a manifest; publishers use it (via the CLI) so
// that any JSON encoding of the same document verifies.
func SignManifest(priv ed25519.PrivateKey, manifestJSON []byte) ([]byte, error) {
	return SignManifestKey(signing.Ed25519Private(priv), manifestJSON)
}

// SignManifestKey is SignManifest for any signing algorithm (Ed25519 or hybrid).
func SignManifestKey(k signing.PrivateKey, manifestJSON []byte) ([]byte, error) {
	canon, err := canonical(manifestJSON)
	if err != nil {
		return nil, fmt.Errorf("%w: %v", ErrInvalid, err)
	}
	return k.Sign("tool", canon), nil
}

// Register verifies a signed manifest (schema, then signature over its canonical bytes) and
// stores it for the caller's environment. A newly signed version replaces the old one and
// lifts a quarantine; nothing unsigned or untrusted is ever stored.
func (r *Registry) Register(ctx context.Context, manifestJSON []byte, keyID string, sig []byte) (Tool, error) {
	var t Tool
	err := tenancy.WithTx(ctx, r.DB, func(tx pgx.Tx) error {
		var err error
		t, err = r.RegisterTx(ctx, tx, manifestJSON, keyID, sig)
		return err
	})
	return t, err
}

// RegisterTx is Register inside the caller's transaction (opened with tenancy.WithTx), so a
// release can materialize all of its tools and prompts atomically (M5).
func (r *Registry) RegisterTx(ctx context.Context, tx pgx.Tx, manifestJSON []byte, keyID string, sig []byte) (Tool, error) {
	canon, err := canonical(manifestJSON)
	if err != nil {
		return Tool{}, fmt.Errorf("%w: %v", ErrInvalid, err)
	}
	var doc any
	_ = json.Unmarshal(canon, &doc)
	if err := contracts.Validate(contracts.SchemaToolManifest, doc); err != nil {
		return Tool{}, fmt.Errorf("%w: %v", ErrInvalid, err)
	}
	if err := r.Keys.Verify(keyID, "tool", canon, sig); err != nil {
		return Tool{}, err
	}
	t := fromManifest(canon)
	if _, err := HeaderParams(t.InputSchema); err != nil {
		return Tool{}, err
	}
	p, err := tenancy.From(ctx)
	if err != nil {
		return Tool{}, err
	}
	if _, err := audit.Append(ctx, tx, audit.Event{Type: "tool.registered", Payload: map[string]any{
		"tool": t.Name, "digest": t.Digest, "key_id": keyID, "access_mode": t.AccessMode,
		"destructive": t.Destructive, "requires_hitl": t.RequiresHITL,
	}}); err != nil {
		return Tool{}, err
	}
	_, err = tx.Exec(ctx, `INSERT INTO surya.tool_registry (tenant_id, environment_id, name, server_url,
		access_mode, destructive, requires_hitl, schema_sha256, manifest, digest, key_id, signature)
		VALUES ($1, $2, $3, $4, $5, $6, $7, $8, $9, $10, $11, $12)
		ON CONFLICT (tenant_id, environment_id, name) DO UPDATE SET server_url = EXCLUDED.server_url,
		  access_mode = EXCLUDED.access_mode, destructive = EXCLUDED.destructive,
		  requires_hitl = EXCLUDED.requires_hitl, schema_sha256 = EXCLUDED.schema_sha256,
		  manifest = EXCLUDED.manifest, digest = EXCLUDED.digest, key_id = EXCLUDED.key_id,
		  signature = EXCLUDED.signature, status = 'active', status_reason = NULL, registered_at = now()`,
		p.TenantID, p.EnvironmentID, t.Name, t.ServerURL, t.AccessMode, t.Destructive, t.RequiresHITL,
		t.SchemaSHA256, string(canon), t.Digest, keyID, sig)
	return t, err
}

// fromManifest is the tool of a validated canonical manifest.
func fromManifest(canon []byte) Tool {
	var m manifest
	_ = json.Unmarshal(canon, &m)
	schema, _ := canonical(m.InputSchema)
	return Tool{
		Name: m.Name, Server: strings.SplitN(m.Name, "/", 2)[0], ServerURL: m.Server, Description: m.Description,
		AccessMode: m.AccessMode, Destructive: m.Destructive, RequiresHITL: m.RequiresHITL,
		InputSchema: schema, SchemaSHA256: signing.Digest(schema), EgressAllow: m.EgressAllow,
		Protocol: protocol(m.Protocol), CardKeys: m.CardKeys, Audience: m.Audience,
		Digest: signing.Digest(canon), interfaceSHA256: interfaceDigest(canon),
	}
}

func protocol(p string) string {
	if p == "" {
		return "mcp"
	}
	return p
}

const selectTool = `SELECT name, server_url, manifest::json->>'description', access_mode, destructive,
	requires_hitl, manifest::json->'input_schema', schema_sha256, status = 'quarantined',
	manifest, key_id, signature FROM surya.tool_registry`

// scan re-verifies the stored signature on every read, so a row edited in the database
// (bypassing Register) is never trusted.
func (r *Registry) scan(row pgx.Row) (Tool, error) {
	var t Tool
	var desc *string
	var schema []byte
	var stored, keyID string
	var sig []byte
	if err := row.Scan(&t.Name, &t.ServerURL, &desc, &t.AccessMode, &t.Destructive, &t.RequiresHITL,
		&schema, &t.SchemaSHA256, &t.Quarantined, &stored, &keyID, &sig); err != nil {
		if errors.Is(err, pgx.ErrNoRows) {
			return Tool{}, ErrNotFound
		}
		return Tool{}, err
	}
	canon, err := canonical([]byte(stored))
	if err != nil {
		return Tool{}, signing.ErrSignature
	}
	if err := r.Keys.Verify(keyID, "tool", canon, sig); err != nil {
		return Tool{}, err
	}
	var m manifest
	_ = json.Unmarshal(canon, &m)
	if m.AccessMode != t.AccessMode || m.Destructive != t.Destructive || m.RequiresHITL != t.RequiresHITL ||
		m.Server != t.ServerURL || m.Name != t.Name {
		return Tool{}, signing.ErrSignature // indexed columns disagree with the signed manifest
	}
	if desc != nil {
		t.Description = *desc
	}
	t.InputSchema = schema
	t.EgressAllow = m.EgressAllow
	t.Digest, t.interfaceSHA256 = signing.Digest(canon), interfaceDigest(canon)
	t.Server = strings.SplitN(t.Name, "/", 2)[0]
	t.Protocol, t.CardKeys, t.Audience = protocol(m.Protocol), m.CardKeys, m.Audience
	return t, nil
}

// Lookup returns an active tool. Quarantined tools return ErrQuarantined.
func (r *Registry) Lookup(ctx context.Context, name string) (Tool, error) {
	var t Tool
	err := tenancy.WithTx(ctx, r.DB, func(tx pgx.Tx) error {
		var err error
		t, err = r.LookupTx(ctx, tx, name)
		return err
	})
	return t, err
}

// List returns the active tools of one logical server, ordered by name (deterministic, as
// MCP 2026-07-28 recommends for tools/list).
func (r *Registry) List(ctx context.Context, server string) ([]Tool, error) {
	var out []Tool
	err := tenancy.WithTx(ctx, r.DB, func(tx pgx.Tx) error {
		rows, err := tx.Query(ctx, selectTool+` WHERE name LIKE $1 AND status = 'active' ORDER BY name`,
			server+"/%")
		if err != nil {
			return err
		}
		defer rows.Close()
		for rows.Next() {
			t, err := r.scan(rows)
			if err != nil {
				return err
			}
			out = append(out, t)
		}
		return rows.Err()
	})
	return out, err
}
