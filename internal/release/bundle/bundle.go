// Package bundle is the immutable release unit (M5): one domain pack at one commit, encoded
// canonically, addressed by "sha256:<hex>" of that encoding and signed with the platform
// release key. The digest is always recomputed by SURYA; an uploaded digest is never trusted.
package bundle

import (
	"bytes"
	"crypto/ed25519"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"path"
	"regexp"
	"sort"
	"strings"

	"github.com/NagaRameshKB/surya/internal/registry/signing"
)

// Format is the only accepted bundle format.
const Format = "surya.bundle.v1"

// Limits (M5-design §2).
const (
	MaxBytes = 8 << 20
	MaxFiles = 512
	// SignKind is the signing kind of the release signature over the digest.
	SignKind = "bundle"
)

// ErrInvalid wraps every structural failure.
var ErrInvalid = errors.New("bundle: invalid")

var (
	commitRE = regexp.MustCompile(`^([0-9a-f]{40}|[0-9a-f]{64})$`)
	repoRE   = regexp.MustCompile(`^[A-Za-z0-9_.-]{1,100}/[A-Za-z0-9_.-]{1,100}$`)
	pathRE   = regexp.MustCompile(`^[A-Za-z0-9_][A-Za-z0-9_./-]{0,199}$`)
	digestRE = regexp.MustCompile(`^sha256:[0-9a-f]{64}$`)
)

// File is one file of the pack; Path is relative to the pack root. The repository's
// CODEOWNERS travels as the file named "CODEOWNERS".
type File struct {
	Path    string `json:"path"`
	SHA256  string `json:"sha256"`
	Content []byte `json:"content_b64"`
}

// Bundle is the wire and storage form (canonical JSON of this struct).
type Bundle struct {
	Format       string `json:"format"`
	RepositoryID int64  `json:"repository_id"`
	Repository   string `json:"repository"`
	CommitSHA    string `json:"commit_sha"`
	PackPath     string `json:"pack_path"` // the pack's directory in the repository ("." = root)
	Files        []File `json:"files"`
}

// New builds a bundle from files (path -> content), sorting and hashing them.
func New(repoID int64, repo, commit, packPath string, files map[string][]byte) (*Bundle, error) {
	b := &Bundle{Format: Format, RepositoryID: repoID, Repository: repo, CommitSHA: commit, PackPath: packPath}
	for p, c := range files {
		s := sha256.Sum256(c)
		b.Files = append(b.Files, File{Path: p, SHA256: hex.EncodeToString(s[:]), Content: c})
	}
	sort.Slice(b.Files, func(i, j int) bool { return b.Files[i].Path < b.Files[j].Path })
	return b, b.check()
}

// Decode parses an upload and checks its structure. The caller re-encodes with Encode.
func Decode(raw []byte) (*Bundle, error) {
	if len(raw) > MaxBytes*2 { // base64 inflates content by 4/3
		return nil, fmt.Errorf("%w: larger than %d bytes", ErrInvalid, MaxBytes)
	}
	var b Bundle
	dec := json.NewDecoder(bytes.NewReader(raw))
	dec.DisallowUnknownFields()
	if err := dec.Decode(&b); err != nil {
		return nil, fmt.Errorf("%w: %v", ErrInvalid, err)
	}
	if dec.More() {
		return nil, fmt.Errorf("%w: trailing data", ErrInvalid)
	}
	return &b, b.check()
}

func (b *Bundle) check() error {
	switch {
	case b.Format != Format:
		return fmt.Errorf("%w: format must be %s", ErrInvalid, Format)
	case b.RepositoryID <= 0 || !repoRE.MatchString(b.Repository):
		return fmt.Errorf("%w: repository", ErrInvalid)
	case !commitRE.MatchString(b.CommitSHA):
		return fmt.Errorf("%w: commit_sha", ErrInvalid)
	case b.PackPath == "" || strings.Contains(b.PackPath, ".."):
		return fmt.Errorf("%w: pack_path", ErrInvalid)
	case len(b.Files) == 0 || len(b.Files) > MaxFiles:
		return fmt.Errorf("%w: 1..%d files", ErrInvalid, MaxFiles)
	}
	total := 0
	for i, f := range b.Files {
		if !validPath(f.Path) {
			return fmt.Errorf("%w: path %q", ErrInvalid, f.Path)
		}
		if i > 0 && b.Files[i-1].Path >= f.Path {
			return fmt.Errorf("%w: files must be sorted and unique", ErrInvalid)
		}
		s := sha256.Sum256(f.Content)
		if hex.EncodeToString(s[:]) != f.SHA256 {
			return fmt.Errorf("%w: %s: sha256 mismatch", ErrInvalid, f.Path)
		}
		total += len(f.Content)
	}
	if total > MaxBytes {
		return fmt.Errorf("%w: content larger than %d bytes", ErrInvalid, MaxBytes)
	}
	return nil
}

func validPath(p string) bool {
	if p == "CODEOWNERS" {
		return true
	}
	if !pathRE.MatchString(p) || path.Clean(p) != p || strings.Contains(p, "..") {
		return false
	}
	switch path.Ext(p) {
	case ".yaml", ".yml", ".md", ".json":
		return true
	}
	return false
}

// Encode returns the canonical encoding (the bytes that are stored and digested).
func (b *Bundle) Encode() ([]byte, error) {
	var buf bytes.Buffer
	enc := json.NewEncoder(&buf)
	enc.SetEscapeHTML(false)
	if err := enc.Encode(b); err != nil {
		return nil, err
	}
	return bytes.TrimSuffix(buf.Bytes(), []byte("\n")), nil
}

// Digest of canonical bytes.
func Digest(canonical []byte) string {
	s := sha256.Sum256(canonical)
	return "sha256:" + hex.EncodeToString(s[:])
}

// Sign signs a digest with the release key.
func Sign(priv ed25519.PrivateKey, digest string) []byte {
	return SignKey(signing.Ed25519Private(priv), digest)
}

// SignKey signs a digest with the release key of any algorithm (Ed25519 or hybrid).
func SignKey(k signing.PrivateKey, digest string) []byte {
	return k.Sign(SignKind, []byte(digest))
}

// Open re-hashes stored bytes, checks they match the expected digest and the release
// signature, and decodes them. Every deploy, promotion and rollback goes through Open.
func Open(keys signing.Keyring, digest string, stored []byte, keyID string, sig []byte) (*Bundle, error) {
	if !digestRE.MatchString(digest) || Digest(stored) != digest {
		return nil, fmt.Errorf("%w: stored bytes do not match digest %s", ErrInvalid, digest)
	}
	if err := keys.Verify(keyID, SignKind, []byte(digest), sig); err != nil {
		return nil, err
	}
	b, err := Decode(stored)
	if err != nil {
		return nil, err
	}
	if again, err := b.Encode(); err != nil || !bytes.Equal(again, stored) {
		return nil, fmt.Errorf("%w: stored bytes are not canonical", ErrInvalid)
	}
	return b, nil
}

// Map returns the pack files by path (CODEOWNERS excluded).
func (b *Bundle) Map() map[string][]byte {
	m := make(map[string][]byte, len(b.Files))
	for _, f := range b.Files {
		if f.Path != "CODEOWNERS" {
			m[f.Path] = f.Content
		}
	}
	return m
}

// CodeOwners returns the CODEOWNERS file, if present.
func (b *Bundle) CodeOwners() []byte {
	for _, f := range b.Files {
		if f.Path == "CODEOWNERS" {
			return f.Content
		}
	}
	return nil
}
