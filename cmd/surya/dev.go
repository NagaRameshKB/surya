package main

import (
	"context"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"strings"
)

// devCommand is the quick start (docs/design/quickstart.md). Everything it creates is
// development material, which production gateways refuse:
//
//	surya dev init --src <repo> --out <dir>         generate keys, certificates and configs
//	surya dev env --dir <dir>                        print the exports compose needs (stdout)
//	surya dev seed --src <repo> --dir <dir>          tenant, pack and Dex users (database up)
//	surya dev walkthrough --dir <dir> [--auto]   the scripted demo; non-zero if a step goes wrong
//	surya dev users --dir <dir>                      print the sign-in users and passwords
//	surya dev token --dir <dir> <user>               print a token of a user, valid at both gateways
//	surya dev clean --dir <dir>                      delete everything init and seed wrote
func devCommand(ctx context.Context, args []string, out, errOut io.Writer, env func(string) string) int {
	if len(args) == 0 {
		fmt.Fprintln(errOut, "usage: surya dev {init|env|seed|users|token|walkthrough|clean} ...")
		return 2
	}
	switch args[0] {
	case "init":
		return devInit(args[1:], out, errOut)
	case "env":
		return devEnv(args[1:], out, errOut)
	case "seed":
		return devSeed(ctx, args[1:], out, errOut, env)
	case "walkthrough":
		return devWalkthrough(ctx, args[1:], out, errOut)
	case "clean":
		return devClean(args[1:], out, errOut)
	case "users":
		return devUsers(args[1:], out, errOut)
	case "token":
		return devToken(ctx, args[1:], out, errOut)
	}
	fmt.Fprintln(errOut, "usage: surya dev {init|env|seed|users|token|walkthrough|clean} ...")
	return 2
}

// dirFlag parses the single --dir flag of env and clean.
func dirFlag(args []string, errOut io.Writer) (string, bool) {
	if len(args) != 2 || (args[0] != "--dir" && args[0] != "-dir") || args[1] == "" {
		fmt.Fprintln(errOut, "usage: --dir <quick-start dir>")
		return "", false
	}
	return filepath.Clean(args[1]), true
}

// devEnv prints `export NAME='value'` for every variable compose.yaml requires, read from the
// quick-start directory, for `eval` in the shell that runs compose (never an .env file).
func devEnv(args []string, out, errOut io.Writer) int {
	dir, ok := dirFlag(args, errOut)
	if !ok {
		return 2
	}
	sec, err := readSecrets(dir)
	if err != nil {
		fmt.Fprintln(errOut, "dev env:", err)
		return 1
	}
	const tail = " dbname=surya sslmode=verify-full sslrootcert=/etc/surya/pki/ca.crt"
	vars := map[string]string{
		"POSTGRES_PASSWORD": sec["POSTGRES_PASSWORD"], "TEMPORAL_DB_PASSWORD": sec["TEMPORAL_DB_PASSWORD"],
		"SURYA_KEK": sec["SURYA_KEK"], "SURYA_CACHE_KEY": sec["SURYA_CACHE_KEY"], "SURYA_HALT_SEED": sec["SURYA_HALT_SEED"],
		"SURYA_A2A_CARD_KEY": sec["SURYA_A2A_CARD_KEY"],
		"SURYA_ADMIN_DSN":    "host=postgres user=surya_admin password=" + sec["POSTGRES_PASSWORD"] + tail,
		"SURYA_DB_DSN":       "host=postgres user=surya_app password=" + sec["SURYA_APP_PASSWORD"] + tail,
	}
	for _, k := range sortedKeys(vars) {
		fmt.Fprintf(out, "export %s='%s'\n", k, strings.ReplaceAll(vars[k], "'", `'\''`))
	}
	return 0
}

// devClean removes the contents of a quick-start directory (only one that init created:
// it must hold secrets/SURYA_RELEASE_SEED).
func devClean(args []string, out, errOut io.Writer) int {
	dir, ok := dirFlag(args, errOut)
	if !ok {
		return 2
	}
	// #nosec G703 -- the operator names the directory; the CLI runs with the operator's own
	// permissions, and only a directory that init wrote (it holds the release seed) is cleaned.
	if _, err := os.Stat(filepath.Join(dir, secretsDir, "SURYA_RELEASE_SEED")); err != nil {
		fmt.Fprintln(errOut, "dev clean: not a quick-start directory:", dir)
		return 1
	}
	entries, err := os.ReadDir(dir)
	if err != nil {
		fmt.Fprintln(errOut, "dev clean:", err)
		return 1
	}
	for _, e := range entries {
		if err := os.RemoveAll(filepath.Join(dir, e.Name())); err != nil { // #nosec G703 -- entries of that directory
			fmt.Fprintln(errOut, "dev clean:", err)
			return 1
		}
	}
	fmt.Fprintln(out, "removed the quick-start material in", dir)
	return 0
}

func sortedKeys(m map[string]string) []string {
	b := make(map[string][]byte, len(m))
	for k := range m {
		b[k] = nil
	}
	return sortedFiles(b)
}

// devUsers prints the quick start's sign-in users and their generated passwords.
func devUsers(args []string, out, errOut io.Writer) int {
	dir, ok := dirFlag(args, errOut)
	if !ok {
		return 2
	}
	sec, err := readSecrets(dir)
	if err != nil {
		fmt.Fprintln(errOut, "dev users:", err)
		return 1
	}
	fmt.Fprintln(out, "Quick-start users (development passwords, this machine only):")
	for _, u := range seedUsers {
		fmt.Fprintf(out, "  %-32s %-24s role %s\n", u.name+userDomain, sec["QUICKSTART_PASSWORD_"+strings.ToUpper(u.name)], u.role)
	}
	return 0
}
