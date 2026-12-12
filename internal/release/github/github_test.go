package github

import (
	"context"
	"errors"
	"strings"
	"testing"
	"time"

	"github.com/NagaRameshKB/surya/internal/testoidc"
)

const sha = "0123456789abcdef0123456789abcdef01234567"

var secret = []byte(strings.Repeat("s", 32))

func TestWebhookSignature(t *testing.T) {
	body := []byte(`{"ref":"refs/heads/main"}`)
	h := Sign(secret, body)
	if err := VerifySignature(secret, body, h); err != nil {
		t.Fatal(err)
	}
	for name, c := range map[string]struct {
		secret []byte
		body   string
		header string
	}{
		"tampered body": {secret, `{"ref":"refs/heads/evil"}`, h},
		"other secret":  {[]byte(strings.Repeat("t", 32)), string(body), h},
		"short secret":  {[]byte("short"), string(body), Sign([]byte("short"), body)},
		"sha1 header":   {secret, string(body), "sha1=" + strings.TrimPrefix(h, "sha256=")[:40]},
		"missing":       {secret, string(body), ""},
		"not hex":       {secret, string(body), "sha256=zz"},
		"truncated":     {secret, string(body), h[:len(h)-2]},
	} {
		if err := VerifySignature(c.secret, []byte(c.body), c.header); !errors.Is(err, ErrSignature) {
			t.Errorf("%s: %v", name, err)
		}
	}
	if !ValidDelivery("72d3162e-cc78-11e3-81ab-4c9367dc0958") || ValidDelivery("1") {
		t.Error("delivery id check")
	}
}

func TestParsePush(t *testing.T) {
	p, err := ParsePush([]byte(`{"ref":"refs/heads/main","after":"` + sha + `","repository":{"id":7,"full_name":"o/r"}}`))
	if err != nil || p.RepositoryID != 7 || p.After != sha || p.Repository != "o/r" {
		t.Fatalf("%+v %v", p, err)
	}
	for name, body := range map[string]string{
		"tag":      `{"ref":"refs/tags/v1","after":"` + sha + `","repository":{"id":7}}`,
		"bad sha":  `{"ref":"refs/heads/main","after":"HEAD","repository":{"id":7}}`,
		"no repo":  `{"ref":"refs/heads/main","after":"` + sha + `"}`,
		"not json": `x`,
	} {
		if _, err := ParsePush([]byte(body)); !errors.Is(err, ErrPayload) {
			t.Errorf("%s: %v", name, err)
		}
	}
	if p, err := ParsePush([]byte(`{"ref":"refs/heads/main","deleted":true,"after":"0000000000000000000000000000000000000000","repository":{"id":7}}`)); err != nil || !p.Deleted {
		t.Errorf("branch deletion: %+v %v", p, err)
	}
}

func claims() map[string]any {
	return map[string]any{
		"repository": "acme/ops-packs", "repository_id": "99", "ref": "refs/heads/main", "ref_type": "branch",
		"ref_protected": "true", "sha": sha, "event_name": "push",
		"job_workflow_ref": "acme/ops-packs/.github/workflows/release.yaml@refs/heads/main",
	}
}

func TestActionsTokenBinding(t *testing.T) {
	ctx := context.Background()
	is := testoidc.New(t)
	v, err := NewVerifier(ctx, is.URL, "surya-release")
	if err != nil {
		t.Fatal(err)
	}
	b := Binding{RepositoryID: 99, Repository: "acme/ops-packs", Branch: "main", Workflow: ".github/workflows/release.yaml"}
	c, err := v.Verify(ctx, is.Token(t, "surya-release", claims()))
	if err != nil {
		t.Fatal(err)
	}
	if err := c.Check(b, sha); err != nil {
		t.Fatal(err)
	}
	bad := map[string]map[string]any{
		"other repo":         {"repository_id": "100"},
		"other branch":       {"ref": "refs/heads/dev", "job_workflow_ref": "acme/ops-packs/.github/workflows/release.yaml@refs/heads/dev"},
		"unprotected":        {"ref_protected": "false"},
		"protection missing": {"ref_protected": nil},
		"pull request":       {"event_name": "pull_request"},
		"other workflow":     {"job_workflow_ref": "acme/ops-packs/.github/workflows/evil.yaml@refs/heads/main"},
		"fork workflow":      {"job_workflow_ref": "mallory/ops-packs/.github/workflows/release.yaml@refs/heads/main"},
		"other commit":       {"sha": strings.Repeat("f", 40)},
		"tag ref type":       {"ref_type": "tag"},
	}
	for name, over := range bad {
		m := claims()
		for k, v := range over {
			if v == nil {
				delete(m, k)
			} else {
				m[k] = v
			}
		}
		c, err := v.Verify(ctx, is.Token(t, "surya-release", m))
		if err != nil {
			t.Fatal(err)
		}
		if err := c.Check(b, sha); !errors.Is(err, ErrToken) {
			t.Errorf("%s accepted: %v", name, err)
		}
	}
	m := claims()
	delete(m, "job_workflow_ref")
	m["workflow_ref"] = "acme/ops-packs/.github/workflows/release.yaml@refs/heads/main"
	m["ref_protected"] = true
	if c, _ := v.Verify(ctx, is.Token(t, "surya-release", m)); c.Check(b, sha) != nil {
		t.Error("workflow_ref fallback with a boolean ref_protected rejected")
	}
	// Signature, audience, issuer and expiry are checked before any claim.
	other := testoidc.New(t)
	for name, tok := range map[string]string{
		"other audience": is.Token(t, "surya-gw", claims()),
		"other issuer":   other.Token(t, "surya-release", claims()),
		"expired":        is.Token(t, "surya-release", map[string]any{"exp": time.Now().Add(-time.Minute).Unix()}),
		"garbage":        "a.b.c",
	} {
		if _, err := v.Verify(ctx, tok); !errors.Is(err, ErrToken) {
			t.Errorf("%s: %v", name, err)
		}
	}
	if _, err := NewVerifier(ctx, "", "x"); err == nil {
		t.Error("empty issuer accepted")
	}
	if _, err := NewVerifier(ctx, "http://127.0.0.1:1", "x"); err == nil {
		t.Error("unreachable issuer accepted")
	}
}
