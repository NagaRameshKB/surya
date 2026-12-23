package main

import (
	"flag"
	"fmt"
	"io"
	"os"
	"path/filepath"

	"github.com/NagaRameshKB/surya/internal/release/bundle"
)

// releaseBundle implements
//
//	surya release bundle --repo-root . --pack domain-packs/core-ops-demo --repository o/r \
//	  --repository-id N --commit SHA [--out bundle.json]
//
// It builds the canonical bundle for one commit, validates it exactly as SURYA will (schemas,
// references, CODEOWNERS coverage) and prints its digest. It signs nothing: SURYA signs the
// bundle after verifying the Actions OIDC token of the uploading job.
func releaseBundle(args []string, out, errOut io.Writer) int {
	fs := flag.NewFlagSet("surya release bundle", flag.ContinueOnError)
	fs.SetOutput(errOut)
	root := fs.String("repo-root", ".", "repository checkout")
	pack := fs.String("pack", "", "pack directory relative to the repository root")
	repo := fs.String("repository", "", "owner/name")
	repoID := fs.Int64("repository-id", 0, "numeric GitHub repository id")
	commit := fs.String("commit", "", "commit SHA being released")
	dest := fs.String("out", "", "write the bundle here (default stdout)")
	if err := fs.Parse(args); err != nil || *pack == "" || *repo == "" || *repoID <= 0 || *commit == "" {
		fmt.Fprintln(errOut, "usage: surya release bundle --pack <dir> --repository <o/r> --repository-id <n> --commit <sha> [--repo-root .] [--out file]")
		return 2
	}
	files, err := bundle.FromRepo(os.DirFS(filepath.Clean(*root)), *pack)
	if err != nil {
		fmt.Fprintln(errOut, err)
		return 1
	}
	b, err := bundle.New(*repoID, *repo, *commit, *pack, files)
	if err != nil {
		fmt.Fprintln(errOut, err)
		return 1
	}
	p, err := bundle.ValidateNew(b)
	if err != nil {
		fmt.Fprintln(errOut, err)
		return 1
	}
	raw, err := b.Encode()
	if err != nil {
		fmt.Fprintln(errOut, err)
		return 1
	}
	w := out
	if *dest != "" {
		f, err := os.OpenFile(filepath.Clean(*dest), os.O_CREATE|os.O_TRUNC|os.O_WRONLY, 0o600)
		if err != nil {
			fmt.Fprintln(errOut, err)
			return 1
		}
		defer f.Close()
		w = f
	}
	if _, err := w.Write(raw); err != nil {
		fmt.Fprintln(errOut, err)
		return 1
	}
	fmt.Fprintf(errOut, "%s %s@%s %d files %s\n", bundle.Digest(raw), p.Name, p.Version, len(b.Files), *commit)
	return 0
}
