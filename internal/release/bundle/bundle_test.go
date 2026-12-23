package bundle

import (
	"bytes"
	"crypto/ed25519"
	"crypto/rand"
	"errors"
	"os"
	"strings"
	"testing"
	"testing/fstest"

	"github.com/NagaRameshKB/surya/internal/registry/signing"
)

const commit = "0123456789abcdef0123456789abcdef01234567"

// demo returns the reference pack as it sits in this repository, with its CODEOWNERS.
func demo(t *testing.T) *Bundle {
	t.Helper()
	files, err := FromRepo(os.DirFS("../../.."), "domain-packs/core-ops-demo")
	if err != nil {
		t.Fatal(err)
	}
	b, err := New(42, "NagaRameshKB/surya", commit, "domain-packs/core-ops-demo", files)
	if err != nil {
		t.Fatal(err)
	}
	return b
}

func TestReferencePackBundles(t *testing.T) {
	b := demo(t)
	p, err := Validate(b)
	if err != nil {
		t.Fatal(err)
	}
	if len(p.Agents) != 1 || len(p.Tools) != 2 || len(p.Evals) != 2 || p.Prompts["triage"] == "" {
		t.Fatalf("pack %+v", p)
	}
	raw, err := b.Encode()
	if err != nil {
		t.Fatal(err)
	}
	// Re-encoding a decoded bundle is byte-identical: the digest does not depend on the client.
	again, err := Decode(raw)
	if err != nil {
		t.Fatal(err)
	}
	raw2, _ := again.Encode()
	if !bytes.Equal(raw, raw2) || Digest(raw) != Digest(raw2) || !strings.HasPrefix(Digest(raw), "sha256:") {
		t.Fatal("encoding is not canonical")
	}
}

func TestOpenVerifiesDigestAndSignature(t *testing.T) {
	pub, priv, _ := ed25519.GenerateKey(rand.Reader)
	keys := signing.Keyring{"release-1": signing.Ed25519Public(pub)}
	raw, _ := demo(t).Encode()
	d := Digest(raw)
	sig := Sign(priv, d)
	if _, err := Open(keys, d, raw, "release-1", sig); err != nil {
		t.Fatal(err)
	}
	tampered := bytes.Replace(raw, []byte("triage"), []byte("triagX"), 1)
	_, other, _ := ed25519.GenerateKey(rand.Reader)
	for name, c := range map[string]func() error{
		"tampered bytes":   func() error { _, err := Open(keys, d, tampered, "release-1", sig); return err },
		"wrong digest":     func() error { _, err := Open(keys, Digest(tampered), raw, "release-1", sig); return err },
		"foreign key":      func() error { _, err := Open(keys, d, raw, "release-1", Sign(other, d)); return err },
		"unknown key id":   func() error { _, err := Open(keys, d, raw, "release-2", sig); return err },
		"malformed digest": func() error { _, err := Open(keys, "sha256:XY", raw, "release-1", sig); return err },
	} {
		if c() == nil {
			t.Errorf("%s accepted", name)
		}
	}
	// Signed over a non-canonical encoding of the same bundle: refused.
	spaced := append([]byte(" "), raw...)
	if _, err := Open(keys, Digest(spaced), spaced, "release-1", Sign(priv, Digest(spaced))); err == nil {
		t.Error("non-canonical stored bytes accepted")
	}
}

func TestDecodeRejects(t *testing.T) {
	good, _ := demo(t).Encode()
	cases := map[string]string{
		"unknown field": strings.Replace(string(good), `"format"`, `"x":1,"format"`, 1),
		"bad format":    strings.Replace(string(good), Format, "surya.bundle.v0", 1),
		"bad commit":    strings.Replace(string(good), commit, "HEAD", 1),
		"traversal":     strings.Replace(string(good), `"path":"agents/triage.yaml"`, `"path":"../agents/triage.yaml"`, 1),
		"binary file":   strings.Replace(string(good), `"path":"agents/triage.yaml"`, `"path":"agents/triage.exe"`, 1),
		"trailing data": string(good) + "{}",
		"sha mismatch":  strings.Replace(string(good), `"sha256":"`, `"sha256":"0`, 1),
		"not json":      "nope",
	}
	for name, raw := range cases {
		if _, err := Decode([]byte(raw)); !errors.Is(err, ErrInvalid) {
			t.Errorf("%s: %v", name, err)
		}
	}
	big := map[string][]byte{"a.md": bytes.Repeat([]byte("x"), MaxBytes+1)}
	if _, err := New(1, "a/b", commit, ".", big); err == nil {
		t.Error("oversized content accepted")
	}
	many := map[string][]byte{}
	for i := range MaxFiles + 1 {
		many[strings.Repeat("a", 1+i%50)+string(rune('a'+i%26))+".md"] = []byte("x")
	}
	if _, err := New(1, "a/b", commit, ".", many); err == nil && len(many) > MaxFiles {
		t.Error("too many files accepted")
	}
}

func TestCodeOwnersCoverage(t *testing.T) {
	b := demo(t)
	files := b.Map()
	for name, co := range map[string]string{
		"missing":         "",
		"prompts unowned": "* @o\n/domain-packs/core-ops-demo/prompts/\n",
		"last rule wins":  "/domain-packs/ @o\n*.md\n",
		"other directory": "/docs/ @o\n",
		"bad owner":       "* someone\n",
		"negation":        "!* @o\n",
	} {
		f := map[string][]byte{}
		for k, v := range files {
			f[k] = v
		}
		if co != "" {
			f["CODEOWNERS"] = []byte(co)
		}
		nb, err := New(1, "a/b", commit, b.PackPath, f)
		if err != nil {
			t.Fatal(err)
		}
		if _, err := Validate(nb); err == nil {
			t.Errorf("%s: accepted", name)
		}
	}
	for name, co := range map[string]string{
		"star":        "* @o",
		"directory":   "# c\n/domain-packs/ @org/team # trailing\n",
		"unanchored":  "core-ops-demo/ @o",
		"double star": "domain-packs/**/*.yaml @o\ndomain-packs/**/*.md @o\n",
		"email owner": "/domain-packs/core-ops-demo @ops@example.com",
	} {
		f := b.Map()
		f["CODEOWNERS"] = []byte(co)
		nb, _ := New(1, "a/b", commit, b.PackPath, f)
		if _, err := Validate(nb); err != nil {
			t.Errorf("%s: %v", name, err)
		}
	}
}

func TestFromRepoAndInvalidPack(t *testing.T) {
	repo := fstest.MapFS{
		"docs/CODEOWNERS":   {Data: []byte("* @o")},
		"pack/pack.yaml":    {Data: []byte("apiVersion: surya.dev/v1\nkind: DomainPack\nname: x\nversion: 1.0.0\nagents: [agents/a.yaml]\ntools: []\n")},
		"pack/.git/config":  {Data: []byte("x")},
		"pack/bin/tool.exe": {Data: []byte("x")},
		"pack/README.md":    {Data: []byte("x")},
	}
	files, err := FromRepo(repo, "pack")
	if err != nil {
		t.Fatal(err)
	}
	if len(files) != 3 || files["CODEOWNERS"] == nil || files["bin/tool.exe"] != nil {
		t.Fatalf("files %v", files)
	}
	b, _ := New(1, "a/b", commit, "pack", files)
	if _, err := Validate(b); !errors.Is(err, ErrInvalid) {
		t.Fatalf("pack with a missing agent file: %v", err)
	}
	if _, err := FromRepo(repo, "nope"); err == nil {
		t.Error("missing pack dir accepted")
	}
}

// A new bundle needs a complete registration record per agent; a stored one still opens.
func TestValidateNewNeedsRegistration(t *testing.T) {
	b := demo(t)
	if p, err := ValidateNew(b); err != nil || len(p.Agents) != 1 {
		t.Fatalf("complete pack: %+v %v", p, err)
	}
	files := b.Map()
	files["CODEOWNERS"] = b.CodeOwners()
	old, _, _ := strings.Cut(string(files["agents/triage.yaml"]), "purpose:")
	files["agents/triage.yaml"] = []byte(old)
	before, err := New(42, "NagaRameshKB/surya", commit, "domain-packs/core-ops-demo", files)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := Validate(before); err != nil {
		t.Fatalf("a bundle from before registration must still open: %v", err)
	}
	if _, err := ValidateNew(before); !errors.Is(err, ErrInvalid) || !strings.Contains(err.Error(), "missing purpose") {
		t.Fatalf("incomplete record accepted: %v", err)
	}
	delete(files, "CODEOWNERS")
	if bad, err := New(42, "NagaRameshKB/surya", commit, "domain-packs/core-ops-demo", files); err == nil {
		_, err = ValidateNew(bad)
		if !errors.Is(err, ErrInvalid) {
			t.Fatalf("no owners: %v", err)
		}
	}
}
