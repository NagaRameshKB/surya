package main

import (
	"context"
	"flag"
	"fmt"
	"io"
	"regexp"
	"strings"

	"github.com/NagaRameshKB/surya/internal/dbmigrate"
	"github.com/NagaRameshKB/surya/migrations"
)

// AdminDSNEnv names the variable holding the migration/bootstrap connection string (the
// database owner; never the application role). It is read from the environment only.
const AdminDSNEnv = "SURYA_ADMIN_DSN"

var (
	nameRE = regexp.MustCompile(`^[a-z0-9][a-z0-9-]{0,31}$`)
	kindRE = regexp.MustCompile(`^(dev|testing|custom|prod)$`)
)

// dbCommand runs `surya db migrate` and `surya db create-tenant`.
func dbCommand(ctx context.Context, args []string, out, errOut io.Writer, env func(string) string) int {
	if len(args) == 0 || (args[0] != "migrate" && args[0] != "create-tenant") {
		fmt.Fprintln(errOut, "usage: surya db migrate | surya db create-tenant --name <n> --env <name>=<kind> ...")
		return 2
	}
	dsn := env(AdminDSNEnv)
	if dsn == "" {
		fmt.Fprintln(errOut, AdminDSNEnv+" is not set")
		return 2
	}
	var envs multi
	fs := flag.NewFlagSet("surya db "+args[0], flag.ContinueOnError)
	fs.SetOutput(errOut)
	name := fs.String("name", "", "tenant name (create-tenant)")
	fs.Var(&envs, "env", "environment <name>=<kind>; repeatable (create-tenant)")
	if err := fs.Parse(args[1:]); err != nil {
		return 2
	}
	conn, err := connect(ctx, env, dsn)
	if err != nil {
		fmt.Fprintln(errOut, "connect:", err)
		return 1
	}
	defer conn.Close(ctx)
	if args[0] == "migrate" {
		applied, err := dbmigrate.Apply(ctx, conn, migrations.FS)
		for _, v := range applied {
			fmt.Fprintln(out, "applied", v)
		}
		if err != nil {
			fmt.Fprintln(errOut, err)
			return 1
		}
		fmt.Fprintf(out, "schema up to date (%d applied now)\n", len(applied))
		return 0
	}
	if !nameRE.MatchString(*name) || len(envs) == 0 {
		fmt.Fprintln(errOut, "--name (lowercase, 1..32) and at least one --env name=kind are required")
		return 2
	}
	tx, err := conn.Begin(ctx)
	if err != nil {
		fmt.Fprintln(errOut, err)
		return 1
	}
	defer func() { _ = tx.Rollback(ctx) }()
	var tid string
	if err := tx.QueryRow(ctx, `INSERT INTO surya.tenants (name) VALUES ($1) RETURNING id::text`, *name).Scan(&tid); err != nil {
		fmt.Fprintln(errOut, "create tenant:", err)
		return 1
	}
	fmt.Fprintf(out, "tenant %s %s\n", *name, tid)
	for _, e := range envs {
		n, k, _ := strings.Cut(e, "=")
		if !nameRE.MatchString(n) || !kindRE.MatchString(k) {
			fmt.Fprintf(errOut, "bad --env %q: want <name>=<dev|testing|custom|prod>\n", e)
			return 2
		}
		var id string
		if err := tx.QueryRow(ctx, `INSERT INTO surya.environments (tenant_id, name, kind, requires_approval_for_write,
			agent_registration) VALUES ($1, $2, $3, $3 = 'prod', CASE WHEN $3 = 'dev' THEN 'report' ELSE 'required' END) RETURNING id::text`, tid, n, k).Scan(&id); err != nil {
			fmt.Fprintln(errOut, "create environment:", err)
			return 1
		}
		fmt.Fprintf(out, "environment %s (%s) %s\n", n, k, id)
	}
	if err := tx.Commit(ctx); err != nil {
		fmt.Fprintln(errOut, err)
		return 1
	}
	return 0
}

type multi []string

func (m *multi) String() string     { return strings.Join(*m, ",") }
func (m *multi) Set(v string) error { *m = append(*m, v); return nil }
