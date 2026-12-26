package main

import (
	"crypto/ed25519"
	"crypto/rand"
	"encoding/base64"
	"errors"
	"flag"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"slices"
	"strings"

	"github.com/NagaRameshKB/surya/internal/devmode"
	"github.com/NagaRameshKB/surya/internal/registry/signing"
)

// Quick-start layout (docs/design/quickstart.md, section 4). The directory mirrors
// deploy/compose (./pki, ./config, ./initdb), so compose.yaml runs unchanged with it as the
// project directory; secrets/ holds one file per variable and is never an .env file.
const (
	secretsDir   = "secrets"
	devCertDays  = 30
	haltKeyID    = "halt:quickstart"
	releaseKeyID = "release:quickstart"
)

// Owners of private keys inside the containers (deploy/compose/make-pki.sh).
const (
	uidPostgres = 999
	uidTemporal = 1000
	uidDex      = 1001
	uidSurya    = 65532
)

// devSecrets are the generated values, one file each under secrets/.
var devSecrets = []string{
	"POSTGRES_PASSWORD", "TEMPORAL_DB_PASSWORD", "SURYA_APP_PASSWORD", "SURYA_KEK", "SURYA_CACHE_KEY",
	"SURYA_HALT_SEED", "SURYA_RELEASE_SEED", "SURYA_A2A_CARD_KEY", "DEX_CLIENT_SECRET",
	"QUICKSTART_PASSWORD_OPERATOR", "QUICKSTART_PASSWORD_APPROVER", "QUICKSTART_PASSWORD_ADMIN",
	"QUICKSTART_PASSWORD_AGENT",
}

// devInit writes a fresh quick-start directory: a development CA and certificates, development
// keys and secrets, and the gateway configs rendered from deploy/quickstart.
//
//	surya dev init --src <repo>/deploy --out <dir>
func devInit(args []string, out, errOut io.Writer) int {
	fs := flag.NewFlagSet("surya dev init", flag.ContinueOnError)
	fs.SetOutput(errOut)
	src := fs.String("src", "", "the repository's deploy/ directory")
	dir := fs.String("out", "", "quick-start directory to create")
	if err := fs.Parse(args); err != nil || *src == "" || *dir == "" {
		fmt.Fprintln(errOut, "usage: surya dev init --src <repo>/deploy --out <dir>")
		return 2
	}
	if err := initDir(filepath.Clean(*src), filepath.Clean(*dir)); err != nil {
		fmt.Fprintln(errOut, "dev init:", err)
		return 1
	}
	fmt.Fprintln(out, "quick start initialised in", *dir, "(development material only)")
	return 0
}

func initDir(src, dir string) error {
	if _, err := os.Stat(filepath.Join(dir, "pki", "ca.crt")); err == nil {
		return errors.New("already initialised: run `make quickstart-down` first")
	}
	w := &writer{root: dir}
	sec := map[string]string{}
	for _, n := range []string{
		"POSTGRES_PASSWORD", "TEMPORAL_DB_PASSWORD", "SURYA_APP_PASSWORD", "DEX_CLIENT_SECRET",
		"QUICKSTART_PASSWORD_OPERATOR", "QUICKSTART_PASSWORD_APPROVER", "QUICKSTART_PASSWORD_ADMIN",
		"QUICKSTART_PASSWORD_AGENT",
	} {
		sec[n] = token(18)
	}
	sec["SURYA_KEK"] = devmode.SecretPrefix + base64.StdEncoding.EncodeToString(random(32))
	sec["SURYA_CACHE_KEY"] = devmode.SecretPrefix + base64.StdEncoding.EncodeToString(random(32))
	sec["SURYA_A2A_CARD_KEY"] = devmode.SecretPrefix + base64.StdEncoding.EncodeToString(random(ed25519.SeedSize))
	halt, err := signing.GenerateDevKey(signing.HybridMLDSA65)
	if err != nil {
		return err
	}
	rel, err := signing.GenerateDevKey(signing.HybridMLDSA65)
	if err != nil {
		return err
	}
	sec["SURYA_HALT_SEED"], sec["SURYA_RELEASE_SEED"] = halt.Seed(), rel.Seed()
	for _, n := range devSecrets {
		w.file(filepath.Join(secretsDir, n), []byte(sec[n]), 0o600, -1)
	}
	// dex/ is written later by `surya dev seed`, which runs with every capability dropped: it
	// cannot create a directory in a quick-start dir owned by the invoking user, so init does.
	w.dir("dex")
	if err := issuePKI(w); err != nil {
		return err
	}
	keys := strings.NewReplacer("@HALT_PUBLIC_KEY@", halt.Public().String(), "@RELEASE_PUBLIC_KEY@", rel.Public().String())
	for _, f := range []string{"gateway.yaml", "agentgw.yaml"} {
		raw, err := os.ReadFile(filepath.Join(src, "quickstart", f)) // #nosec G304 -- operator-named repo dir
		if err != nil {
			return err
		}
		w.file(filepath.Join("config", f), []byte(keys.Replace(string(raw))), 0o644, -1)
	}
	for from, to := range map[string]string{
		"compose/config/nats.conf":           "config/nats.conf",
		"compose/initdb/10-temporal-role.sh": "initdb/10-temporal-role.sh",
		// compose.yaml mounts Temporal's setup scripts and dynamic config from ./temporal.
		"compose/temporal/setup-schema.sh":     "temporal/setup-schema.sh",
		"compose/temporal/create-namespace.sh": "temporal/create-namespace.sh",
		"compose/temporal/dynamicconfig.yaml":  "temporal/dynamicconfig.yaml",
	} {
		raw, err := os.ReadFile(filepath.Join(src, from)) // #nosec G304 -- operator-named repo dir
		if err != nil {
			return err
		}
		if to == "config/nats.conf" {
			raw = natsUsers(raw)
		}
		w.file(to, raw, 0o755, -1)
	}
	return w.err
}

// natsUsers maps the NATS users to the subjects of the development client certificates,
// which carry the development Organization next to the common name.
func natsUsers(raw []byte) []byte {
	r := strings.NewReplacer(
		`user: "CN=surya-agentgw"`, `user: "CN=surya-agentgw,O=`+devmode.Organization+`"`,
		`user: "CN=surya-gw"`, `user: "CN=surya-gw,O=`+devmode.Organization+`"`)
	return []byte(r.Replace(string(raw)))
}

// issuePKI writes the development CA and every certificate the quick start uses. The CA key
// is never written: nothing can be issued after init.
func issuePKI(w *writer) error {
	ca, err := devmode.NewCA(devCertDays)
	if err != nil {
		return err
	}
	w.file("pki/ca.crt", ca.CertPEM, 0o644, -1)
	for _, c := range []struct {
		dir, cn string
		dns     []string
		client  bool
		owner   int
	}{
		{"pki/nats", "nats", []string{"nats"}, false, 0},
		{"pki/postgres", "postgres", []string{"postgres"}, false, uidPostgres},
		{"pki/temporal", "temporal", []string{"temporal"}, true, uidTemporal},
		{"pki/surya-gw", "surya-gw", nil, true, uidSurya},
		{"pki/surya-agentgw", "surya-agentgw", nil, true, uidSurya},
		{"pki/dex", "dex", []string{"dex.localhost"}, false, uidDex},
		{"pki/demo-llm", "surya-demo", []string{"llm.models.internal"}, false, uidSurya},
		{"pki/demo-mcp", "surya-demo", []string{"mcp.demo-ops.internal"}, false, uidSurya},
		{"config/tls", "surya-gateways", []string{"localhost", "surya-gw", "surya-agentgw"}, false, uidSurya},
	} {
		p, err := ca.Issue(c.cn, c.dns, c.client, devCertDays)
		if err != nil {
			return err
		}
		w.file(filepath.Join(c.dir, "tls.crt"), p.CertPEM, 0o644, -1)
		w.file(filepath.Join(c.dir, "tls.key"), p.KeyPEM, 0o600, c.owner)
	}
	return nil
}

// writer creates files under root, keeping the first error.
type writer struct {
	root string
	err  error
}

// file writes rel with mode; owner >= 0 chowns it (as root; skipped with a warning otherwise,
// e.g. in tests). Directories are 0755 so containers running as other users can enter them.
func (w *writer) file(rel string, data []byte, mode os.FileMode, owner int) {
	if w.err != nil {
		return
	}
	p := filepath.Join(w.root, rel)
	if w.err = os.MkdirAll(filepath.Dir(p), 0o755); w.err != nil { // #nosec G301 -- containers traverse it
		return
	}
	if filepath.Base(filepath.Dir(p)) == secretsDir {
		w.err = os.Chmod(filepath.Dir(p), 0o700) // #nosec G302 -- a directory: owner-only, needs x to enter
	}
	// Write a temporary file and rename it over p: a re-run replaces a file that was handed to
	// another user (Dex's config) without needing to open it.
	tmp := p + ".tmp"
	if w.err == nil {
		// #nosec G306 G703 -- certificates are public, keys get 0600; the operator names the
		// directory and the CLI runs with the operator's own permissions (no boundary to cross).
		w.err = os.WriteFile(tmp, data, mode)
	}
	if w.err == nil {
		w.err = os.Chmod(tmp, mode)
	}
	if w.err == nil && owner >= 0 && os.Geteuid() == 0 {
		w.err = os.Chown(tmp, owner, owner)
	}
	if w.err == nil {
		w.err = os.Rename(tmp, p)
	}
}

// dir creates rel (0755) under root.
func (w *writer) dir(rel string) {
	if w.err == nil {
		w.err = os.MkdirAll(filepath.Join(w.root, rel), 0o755) // #nosec G301 -- Dex's user enters it
	}
}

func random(n int) []byte {
	b := make([]byte, n)
	if _, err := rand.Read(b); err != nil {
		panic("dev: crypto/rand: " + err.Error())
	}
	return b
}

// token is a URL- and shell-safe random password.
func token(n int) string { return base64.RawURLEncoding.EncodeToString(random(n)) }

func sortedFiles(m map[string][]byte) []string {
	out := make([]string, 0, len(m))
	for k := range m {
		out = append(out, k)
	}
	slices.Sort(out)
	return out
}
