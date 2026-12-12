package bundle

import (
	"errors"
	"fmt"
	"io/fs"
	"path"
)

// FromRepo collects the pack at packPath inside a repository checkout (repo) plus the
// repository's CODEOWNERS, in GitHub's lookup order: .github/, root, docs/. Files with other
// extensions are skipped; the result still has to pass Validate on the server.
func FromRepo(repo fs.FS, packPath string) (map[string][]byte, error) {
	packPath = path.Clean(packPath)
	files := map[string][]byte{}
	err := fs.WalkDir(repo, packPath, func(p string, d fs.DirEntry, err error) error {
		if err != nil {
			return err
		}
		if d.IsDir() {
			if p != packPath && path.Base(p)[0] == '.' {
				return fs.SkipDir
			}
			return nil
		}
		rel := p
		if packPath != "." {
			rel = p[len(packPath)+1:]
		}
		if !d.Type().IsRegular() || !validPath(rel) || rel == "CODEOWNERS" {
			return nil
		}
		c, err := fs.ReadFile(repo, p)
		if err != nil {
			return err
		}
		files[rel] = c
		return nil
	})
	if err != nil {
		return nil, fmt.Errorf("bundle: read pack: %w", err)
	}
	for _, p := range []string{".github/CODEOWNERS", "CODEOWNERS", "docs/CODEOWNERS"} {
		c, err := fs.ReadFile(repo, p)
		if err == nil {
			files["CODEOWNERS"] = c
			return files, nil
		}
		if !errors.Is(err, fs.ErrNotExist) {
			return nil, err
		}
	}
	return files, nil
}
