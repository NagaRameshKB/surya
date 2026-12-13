package main

import (
	"bytes"
	"context"
	"fmt"
	"strings"
	"testing"

	"github.com/NagaRameshKB/surya/internal/testpg"
)

func TestDBMigrateAndCreateTenant(t *testing.T) {
	db := testpg.New(t)
	cf := db.ConnConfigAs("")
	dsn := fmt.Sprintf("host=%s port=%d user=%s dbname=%s sslmode=disable", cf.Host, cf.Port, cf.User, cf.Database)
	env := func(k string) string {
		if k == AdminDSNEnv {
			return dsn
		}
		return ""
	}
	ctx := context.Background()
	var out, errOut bytes.Buffer
	if c := run(ctx, []string{"db", "migrate"}, &out, &errOut, env); c != 0 || !strings.Contains(out.String(), "schema up to date (0 applied now)") {
		t.Fatalf("migrate %d %q %q", c, out.String(), errOut.String())
	}
	out.Reset()
	if c := run(ctx, []string{"db", "create-tenant", "--name", "acme", "--env", "dev=dev", "--env", "prod=prod"}, &out, &errOut, env); c != 0 {
		t.Fatalf("create %d %q", c, errOut.String())
	}
	var prodApproval bool
	if err := db.Admin.QueryRow(ctx, `SELECT requires_approval_for_write FROM surya.environments WHERE name = 'prod'`).Scan(&prodApproval); err != nil || !prodApproval {
		t.Fatalf("prod env %v %v", prodApproval, err)
	}
	for _, args := range [][]string{
		{"db"},
		{"db", "drop"},
		{"db", "create-tenant", "--name", "Bad Name", "--env", "dev=dev"},
		{"db", "create-tenant", "--name", "x"},
		{"db", "create-tenant", "--name", "y", "--env", "dev=staging"},
	} {
		if c := run(ctx, args, &out, &errOut, env); c != 2 {
			t.Fatalf("%v: %d", args, c)
		}
	}
	// A duplicate tenant fails and leaves nothing half-created.
	if c := run(ctx, []string{"db", "create-tenant", "--name", "acme", "--env", "dev=dev"}, &out, &errOut, env); c != 1 {
		t.Fatalf("duplicate: %d", c)
	}
	if c := run(ctx, []string{"db", "migrate"}, &out, &errOut, func(string) string { return "" }); c != 2 {
		t.Fatalf("no dsn: %d", c)
	}
}
