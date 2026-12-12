// Package dbmigrate applies the embedded SQL migrations in lexical order, each in its own
// transaction, recording applied versions. It must run with an administrative connection,
// never as surya_app.
package dbmigrate

import (
	"context"
	"fmt"
	"io/fs"
	"sort"
	"strings"

	"github.com/jackc/pgx/v5"
)

const ledger = `CREATE TABLE IF NOT EXISTS public.surya_schema_migrations (
  version text PRIMARY KEY, applied_at timestamptz NOT NULL DEFAULT now())`

// Apply runs every *.sql file in fsys not yet recorded, returning the versions applied.
func Apply(ctx context.Context, conn *pgx.Conn, fsys fs.FS) ([]string, error) {
	if _, err := conn.Exec(ctx, ledger); err != nil {
		return nil, fmt.Errorf("migration ledger: %w", err)
	}
	names, err := fs.Glob(fsys, "*.sql")
	if err != nil {
		return nil, err
	}
	sort.Strings(names)
	var applied []string
	for _, name := range names {
		version := strings.TrimSuffix(name, ".sql")
		var done bool
		err := conn.QueryRow(ctx,
			`SELECT EXISTS (SELECT 1 FROM public.surya_schema_migrations WHERE version = $1)`,
			version).Scan(&done)
		if err != nil {
			return applied, err
		}
		if done {
			continue
		}
		sql, err := fs.ReadFile(fsys, name)
		if err != nil {
			return applied, err
		}
		if err := applyOne(ctx, conn, version, string(sql)); err != nil {
			return applied, fmt.Errorf("migration %s: %w", name, err)
		}
		applied = append(applied, version)
	}
	return applied, nil
}

func applyOne(ctx context.Context, conn *pgx.Conn, version, sql string) error {
	tx, err := conn.Begin(ctx)
	if err != nil {
		return err
	}
	defer func() { _ = tx.Rollback(ctx) }()
	if _, err := tx.Exec(ctx, sql); err != nil {
		return err
	}
	if _, err := tx.Exec(ctx, `RESET ROLE`); err != nil {
		return err
	}
	if _, err := tx.Exec(ctx,
		`INSERT INTO public.surya_schema_migrations (version) VALUES ($1)`, version); err != nil {
		return err
	}
	return tx.Commit(ctx)
}
