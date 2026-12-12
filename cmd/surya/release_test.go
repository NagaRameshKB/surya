package main

import (
	"bytes"
	"context"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/NagaRameshKB/surya/internal/release/bundle"
)

func TestReleaseBundle(t *testing.T) {
	commit := strings.Repeat("ab", 20)
	args := []string{
		"release", "bundle", "--repo-root", "../..", "--pack", "domain-packs/core-ops-demo",
		"--repository", "acme/agents", "--repository-id", "42", "--commit", commit,
	}
	var out, errOut bytes.Buffer
	if code := run(context.Background(), args, &out, &errOut, os.Getenv); code != 0 {
		t.Fatalf("exit %d: %s", code, errOut.String())
	}
	b, err := bundle.Decode(out.Bytes())
	if err != nil || b.CommitSHA != commit || !strings.HasPrefix(errOut.String(), bundle.Digest(out.Bytes())) {
		t.Fatalf("%v %q", err, errOut.String())
	}
	dest := filepath.Join(t.TempDir(), "b.json")
	errOut.Reset()
	if code := run(context.Background(), append(args, "--out", dest), &out, &errOut, os.Getenv); code != 0 {
		t.Fatalf("exit %d: %s", code, errOut.String())
	}
	if st, err := os.Stat(dest); err != nil || st.Mode().Perm() != 0o600 {
		t.Fatalf("out file: %v", err)
	}
	for name, a := range map[string][]string{
		"missing flags": {"release", "bundle"},
		"no pack":       {"release", "bundle", "--pack", "nope", "--repository", "a/b", "--repository-id", "1", "--commit", commit},
		"bad commit":    {"release", "bundle", "--repo-root", "../..", "--pack", "domain-packs/core-ops-demo", "--repository", "a/b", "--repository-id", "1", "--commit", "xyz"},
		"bad out":       append(append([]string{}, args...), "--out", "/nonexistent/dir/b.json"),
	} {
		if code := run(context.Background(), a, &out, &errOut, os.Getenv); code == 0 {
			t.Errorf("%s: accepted", name)
		}
	}
}
