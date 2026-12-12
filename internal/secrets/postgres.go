package secrets

import (
	"context"
	"crypto/rand"
	"encoding/hex"
	"fmt"
	"strings"
	"time"

	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgconn"
)

// Execer is satisfied by *pgxpool.Pool and *pgx.Conn.
type Execer interface {
	Exec(ctx context.Context, sql string, args ...any) (pgconn.CommandTag, error)
}

// PostgresRoles mints a login role per lease that is a member of exactly one pre-provisioned
// template role (the "target"), with VALID UNTIL set to the lease expiry. Revocation disables
// login, terminates the role's sessions and drops it. The admin connection is the backend's
// own root of trust and must only reach the database it serves.
type PostgresRoles struct {
	Admin Execer
	// Templates maps lease targets to template role names, e.g. "orders-ro" -> "tpl_orders_ro".
	// Targets not listed are refused.
	Templates map[string]string
}

// RoleName is deterministic so a lease can be revoked after a broker restart.
func RoleName(leaseID string) string {
	return "surya_lease_" + strings.ReplaceAll(leaseID, "-", "")
}

// Issue creates the lease role.
func (pr *PostgresRoles) Issue(ctx context.Context, g Grant) (Credential, error) {
	tpl, ok := pr.Templates[g.Target]
	if !ok {
		return Credential{}, fmt.Errorf("target %q is not an allowed template", g.Target)
	}
	raw := make([]byte, 24)
	if _, err := rand.Read(raw); err != nil {
		return Credential{}, err
	}
	// Hex alphabet only, so the literal cannot break out of its quotes; identifiers are quoted
	// with pgx.Identifier. CREATE ROLE does not accept bind parameters.
	pw := hex.EncodeToString(raw)
	role := RoleName(g.LeaseID)
	sql := fmt.Sprintf(`CREATE ROLE %s LOGIN INHERIT PASSWORD '%s' VALID UNTIL '%s' IN ROLE %s`,
		pgx.Identifier{role}.Sanitize(), pw, g.ExpiresAt.UTC().Format(time.RFC3339Nano),
		pgx.Identifier{tpl}.Sanitize())
	if _, err := pr.Admin.Exec(ctx, sql); err != nil {
		return Credential{}, err
	}
	return Credential{Kind: "postgres-role", Username: role, Secret: pw}, nil
}

// Revoke disables, disconnects and drops the lease role. Dropping a role that is already gone
// is not an error.
func (pr *PostgresRoles) Revoke(ctx context.Context, g Grant) error {
	role := RoleName(g.LeaseID)
	id := pgx.Identifier{role}.Sanitize()
	stmts := []struct {
		sql  string
		args []any
	}{
		{fmt.Sprintf(`DO $$ BEGIN IF EXISTS (SELECT 1 FROM pg_roles WHERE rolname = '%s') THEN
			EXECUTE 'ALTER ROLE %s NOLOGIN'; END IF; END $$`, role, strings.ReplaceAll(id, "'", "''")), nil},
		{`SELECT pg_terminate_backend(pid) FROM pg_stat_activity WHERE usename = $1`, []any{role}},
		{fmt.Sprintf(`DROP ROLE IF EXISTS %s`, id), nil},
	}
	for _, s := range stmts {
		if _, err := pr.Admin.Exec(ctx, s.sql, s.args...); err != nil {
			return err
		}
	}
	return nil
}
