// Command surya is the operator CLI: the audit ledger tools (M1) and release bundling (M5):
//
//	surya audit verify --tenant <uuid> [--expect-head <seq>:<hash>] [--file chain.jsonl]
//	surya audit export --tenant <uuid> > chain.jsonl
//	surya release bundle --pack <dir> --repository <o/r> --repository-id <n> --commit <sha>
//	surya db migrate                                  (SURYA_ADMIN_DSN, the database owner; M6)
//	surya db create-tenant --name <n> --env dev=dev --env prod=prod
//	surya keys generate [--alg ed25519|ed25519+mldsa65] | surya keys public < seed
//	surya tls check [--required] [--ca file] postgres://db:5432 https://idp:443 ...
//	surya tls-relay --upstream 127.0.0.1:11434 --cert f --key f --client-ca f --allow-cn a,b
//	surya dev {init|env|seed|walkthrough|clean}       (quick start: development material only)
//
// Database access uses SURYA_AUDIT_DSN (connect as surya_auditor; never pass passwords as flags).
package main

import (
	"context"
	"errors"
	"flag"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"strings"

	"github.com/NagaRameshKB/surya/internal/audit"
)

func main() {
	os.Exit(run(context.Background(), os.Args[1:], os.Stdout, os.Stderr, os.Getenv))
}

func run(ctx context.Context, args []string, out, errOut io.Writer, env func(string) string) int {
	if len(args) >= 1 && args[0] == "db" {
		return dbCommand(ctx, args[1:], out, errOut, env)
	}
	if len(args) >= 1 && args[0] == "keys" {
		return keysCommand(args[1:], stdin, out, errOut)
	}
	if len(args) >= 2 && args[0] == "tls" && args[1] == "check" {
		return tlsCheck(ctx, args[2:], out, errOut)
	}
	if len(args) >= 1 && args[0] == "dev" {
		return devCommand(ctx, args[1:], out, errOut, env)
	}
	if len(args) >= 1 && args[0] == "tls-relay" {
		return tlsRelay(ctx, args[1:], errOut)
	}
	if len(args) >= 2 && args[0] == "release" && args[1] == "bundle" {
		return releaseBundle(args[2:], out, errOut)
	}
	if len(args) < 2 || args[0] != "audit" || (args[1] != "verify" && args[1] != "export") {
		fmt.Fprintln(errOut, "usage: surya audit {verify|export} --tenant <uuid> [--expect-head seq:hash] [--file path]")
		fmt.Fprintln(errOut, "       surya release bundle --pack <dir> --repository <o/r> --repository-id <n> --commit <sha>")
		fmt.Fprintln(errOut, "       surya db migrate | surya db create-tenant --name <n> --env <name>=<kind> ...")
		fmt.Fprintln(errOut, "       surya keys generate [--alg ed25519|ed25519+mldsa65] | surya keys public < seed")
		fmt.Fprintln(errOut, "       surya tls check [--required] [--ca file] <https|tls|postgres|nats>://host:port ...")
		fmt.Fprintln(errOut, "       "+strings.TrimPrefix(tlsRelayUsage, "usage: "))
		fmt.Fprintln(errOut, "       surya dev {init|env|seed|walkthrough|clean} ...   (quick start; development material only)")
		return 2
	}
	fs := flag.NewFlagSet("surya audit "+args[1], flag.ContinueOnError)
	fs.SetOutput(errOut)
	tenant := fs.String("tenant", "", "tenant UUID")
	head := fs.String("expect-head", "", "externally published anchor <seq>:<hash>")
	file := fs.String("file", "", "verify an exported JSONL file instead of the database")
	if err := fs.Parse(args[2:]); err != nil || *tenant == "" {
		fmt.Fprintln(errOut, "--tenant is required")
		return 2
	}
	var anchor *audit.Head
	if *head != "" {
		h, err := audit.ParseHead(*head)
		if err != nil {
			fmt.Fprintln(errOut, err)
			return 2
		}
		anchor = &h
	}
	if args[1] == "verify" && *file != "" {
		// #nosec G703 -- the operator names a local export file to read; the CLI runs with the
		// operator's own permissions, so there is no privilege boundary to traverse.
		f, err := os.Open(filepath.Clean(*file))
		if err != nil {
			fmt.Fprintln(errOut, err)
			return 1
		}
		defer f.Close()
		h, n, err := audit.VerifyJSONL(f, *tenant, anchor)
		return report(out, errOut, h, n, err)
	}
	dsn := env("SURYA_AUDIT_DSN")
	if dsn == "" {
		fmt.Fprintln(errOut, "SURYA_AUDIT_DSN is not set")
		return 2
	}
	conn, err := connect(ctx, env, dsn)
	if err != nil {
		fmt.Fprintln(errOut, "connect:", err)
		return 1
	}
	defer conn.Close(ctx)
	if args[1] == "export" {
		n, err := audit.ExportJSONL(ctx, conn, *tenant, out)
		if err != nil {
			fmt.Fprintln(errOut, err)
			return 1
		}
		fmt.Fprintf(errOut, "exported %d records\n", n)
		return 0
	}
	h, n, err := audit.VerifyDB(ctx, conn, *tenant, anchor)
	return report(out, errOut, h, n, err)
}

func report(out, errOut io.Writer, h audit.Head, n int64, err error) int {
	if err != nil {
		fmt.Fprintf(errOut, "FAIL after %d verified records: %v\n", n, err)
		if errors.Is(err, audit.ErrTampered) {
			return 3
		}
		return 1
	}
	fmt.Fprintf(out, "OK %d records; head %s\n", n, h)
	return 0
}
