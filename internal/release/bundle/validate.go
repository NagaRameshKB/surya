package bundle

import (
	"bytes"
	"fmt"
	"io"
	"io/fs"
	"path"
	"time"

	"github.com/NagaRameshKB/surya/contracts"
)

// Validate loads the pack from the bundle (schemas, cross-references, eval suites) and checks
// that CODEOWNERS assigns an owner to every pack file, at its path in the repository.
func Validate(b *Bundle) (*contracts.Pack, error) {
	p, err := contracts.LoadPack(memFS(b.Map()))
	if err != nil {
		return nil, fmt.Errorf("%w: %v", ErrInvalid, err)
	}
	co := b.CodeOwners()
	if co == nil {
		return nil, fmt.Errorf("%w: CODEOWNERS missing: prompts, tools and policies need owner review", ErrInvalid)
	}
	rules, err := parseCodeOwners(co)
	if err != nil {
		return nil, err
	}
	for _, f := range b.Files {
		if f.Path == "CODEOWNERS" {
			continue
		}
		if repoPath := path.Join(b.PackPath, f.Path); !owned(rules, repoPath) {
			return nil, fmt.Errorf("%w: CODEOWNERS assigns no owner to %s", ErrInvalid, repoPath)
		}
	}
	return p, nil
}

// ValidateNew is Validate for a bundle that is not stored yet: every agent must also carry a
// complete registration record. Stored bundles from before registration stay deployable.
func ValidateNew(b *Bundle) (*contracts.Pack, error) {
	p, err := Validate(b)
	if err != nil {
		return nil, err
	}
	if err := p.CheckRegistration(); err != nil {
		return nil, fmt.Errorf("%w: %v", ErrInvalid, err)
	}
	return p, nil
}

// memFS is a read-only fs.FS over the bundle's files (regular files only).
type memFS map[string][]byte

func (m memFS) Open(name string) (fs.File, error) {
	c, ok := m[name]
	if !ok || !fs.ValidPath(name) {
		return nil, &fs.PathError{Op: "open", Path: name, Err: fs.ErrNotExist}
	}
	return &memFile{name: path.Base(name), r: bytes.NewReader(c), size: int64(len(c))}, nil
}

type memFile struct {
	name string
	r    *bytes.Reader
	size int64
}

func (f *memFile) Stat() (fs.FileInfo, error) { return f, nil }
func (f *memFile) Read(p []byte) (int, error) { return f.r.Read(p) }
func (f *memFile) Close() error               { return nil }
func (f *memFile) Name() string               { return f.name }
func (f *memFile) Size() int64                { return f.size }
func (f *memFile) Mode() fs.FileMode          { return 0o444 }
func (f *memFile) ModTime() time.Time         { return time.Time{} }
func (f *memFile) IsDir() bool                { return false }
func (f *memFile) Sys() any                   { return nil }

var _ io.Reader = (*memFile)(nil)
