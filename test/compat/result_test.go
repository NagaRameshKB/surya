//go:build compat

// Package compat runs the real gateways against real model providers and third-party MCP
// servers (OSS-04, docs/design/compatibility-suite.md). It needs the network and, for the
// providers, API keys, so it runs nightly (.github/workflows/compat.yml) and never on a pull
// request. Assertions check structure, never wording: model output varies.
package compat

import (
	"encoding/json"
	"os"
	"path/filepath"
	"regexp"
	"strings"
	"testing"
	"time"

	"github.com/NagaRameshKB/surya/internal/telemetry"
)

// Statuses of one cell of the matrix. scripts/compat-report.sh accepts exactly these.
const (
	pass      = "pass"
	passRetry = "pass_on_retry"
	failed    = "fail"
	notRun    = "not_run"
	notApply  = "n/a"
)

// reporter is the part of testing.T that a check uses.
type reporter interface {
	Helper()
	Errorf(format string, args ...any)
}

type cell struct {
	Status string `json:"status"`
	Note   string `json:"note,omitempty"`
}

type row struct {
	Name    string          `json:"name"`
	Version string          `json:"version"`
	Checks  map[string]cell `json:"checks"`
}

// report is one suite's result file.
type report struct {
	Suite  string   `json:"suite"`
	Date   string   `json:"date"`
	Checks []string `json:"checks"` // column order
	Rows   []*row   `json:"rows"`
}

func newReport(suite string, checks ...string) *report {
	return &report{Suite: suite, Date: time.Now().UTC().Format(time.DateOnly), Checks: checks}
}

// add starts a row whose checks all count as not run until one says otherwise, so a crash can
// never look like a pass.
func (r *report) add(name, version string) *row {
	w := &row{Name: name, Version: version, Checks: map[string]cell{}}
	for _, c := range r.Checks {
		w.Checks[c] = cell{Status: notRun}
	}
	r.Rows = append(r.Rows, w)
	return w
}

func (w *row) skip(status, note string, checks ...string) {
	for _, c := range checks {
		w.Checks[c] = cell{Status: status, Note: note}
	}
}

// run records one check. An error fails the row and the test.
func (w *row) run(t reporter, check string, f func() error) {
	t.Helper()
	w.Checks[check] = cell{Status: failed, Note: "did not finish"}
	if err := f(); err != nil {
		w.Checks[check] = cell{Status: failed, Note: clean(err.Error())}
		t.Errorf("%s / %s: %s", w.Name, check, clean(err.Error()))
		return
	}
	w.Checks[check] = cell{Status: pass}
}

// write stores the report for scripts/compat-report.sh when COMPAT_RESULTS names a directory.
func (r *report) write(t *testing.T) {
	t.Helper()
	raw, err := json.MarshalIndent(r, "", "  ")
	if err != nil {
		t.Fatal(err)
	}
	dir := os.Getenv("COMPAT_RESULTS")
	if dir == "" {
		t.Logf("results:\n%s", raw)
		return
	}
	if err := os.WriteFile(filepath.Join(dir, r.Suite+".json"), append(raw, '\n'), 0o600); err != nil {
		t.Fatal(err)
	}
}

var keyRE = regexp.MustCompile(`(?i)(sk-|AIza|ghs_|ghp_|github_pat_|bearer )[A-Za-z0-9_.*-]+`)

// clean makes error text safe to publish: no keys, no personal data, one short line.
func clean(s string) string {
	for _, p := range providers {
		if k := os.Getenv(p.KeyEnv); p.KeyEnv != "" && len(k) > 4 {
			s = strings.ReplaceAll(s, k, "[key]")
		}
	}
	s = telemetry.Redact(keyRE.ReplaceAllString(s, "[key]"))
	s = strings.Join(strings.Fields(s), " ")
	if r := []rune(s); len(r) > 240 {
		s = string(r[:240]) + "…"
	}
	return s
}

func (w *row) checks() []string {
	out := make([]string, 0, len(w.Checks))
	for c := range w.Checks {
		out = append(out, c)
	}
	return out
}
