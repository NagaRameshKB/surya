//go:build dast

package dast

import (
	"crypto/sha256"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"strings"
	"testing"
	"time"

	"github.com/NagaRameshKB/surya/internal/testoidc"
)

// TestReleaseAbuse attacks the M5 surface from outside: GitHub webhooks and bundle uploads
// (unauthenticated endpoints), then promotion, approval and rollback as tenants and roles
// that must not succeed. After the attacks exactly the legitimate releases exist. The binding
// matches GitHub's immutable repository_id (a renamed repository keeps its binding), so the
// mutable repository name claim is not probed here.
func TestReleaseAbuse(t *testing.T) {
	rt := startRelease(t)
	good := strings.Repeat("c3", 20)
	b := rt.binding

	// Webhooks: unsigned, wrong secret, tenant swap, unknown binding, oversized, garbage ids.
	for name, r := range map[string]reply{
		"unsigned":       rt.hook("acme", b, "", "", pushBody(good)),
		"wrong secret":   rt.hook("acme", b, "guessed-secret-guessed-secret-guessed", "", pushBody(good)),
		"tenant swap":    rt.hook("globex", b, relSecret, "", pushBody(good)),
		"unknown bind":   rt.hook("acme", "00000000-0000-4000-8000-000000000999", relSecret, "", pushBody(good)),
		"bad binding id": rt.hook("acme", "..%2f..%2fetc", relSecret, "", pushBody(good)),
	} {
		if r.status != 401 && r.status != 404 {
			t.Errorf("webhook %s: %d %s", name, r.status, r.body)
		}
	}
	if r := rt.send("POST", "/v1/github/webhooks/not-a-uuid/"+b, "", "application/json", pushBody(good),
		map[string]string{"X-GitHub-Event": "push", "X-GitHub-Delivery": "x"}); r.status != 401 && r.status != 404 {
		t.Errorf("webhook bad tenant: %d %s", r.status, r.body)
	}
	huge := `{"ref":"refs/heads/main","pad":"` + strings.Repeat("x", 8<<20) + `"}`
	if r := rt.hook("acme", b, relSecret, "", huge); r.status < 400 || r.status >= 500 {
		t.Errorf("oversized webhook: %d", r.status)
	}
	if r := rt.hook("acme", b, relSecret, "not-a-delivery-id", pushBody(good)); r.status != 400 {
		t.Errorf("bad delivery id: %d %s", r.status, r.body)
	}
	// A legitimate push, then its exact replay.
	const delivery = "11111111-2222-4333-8444-555555555555"
	if r := rt.hook("acme", b, relSecret, delivery, pushBody(good)); r.status != 202 {
		t.Fatalf("legit webhook: %d %s", r.status, r.body)
	}
	if r := rt.hook("acme", b, relSecret, delivery, pushBody(good)); r.status != 409 {
		t.Errorf("replayed webhook: %d %s", r.status, r.body)
	}

	// Bundle uploads: every token or bundle defect is refused, nothing deploys.
	raw := rt.bundle(good, "You are triage. dast")
	tok := func(edit func(map[string]any)) string {
		c := actionsClaims(good)
		if edit != nil {
			edit(c)
		}
		return "Bearer " + rt.is.Token(t, relAud, c)
	}
	foreign := testoidc.New(t)
	claims := actionsClaims(good)
	claims["iss"], claims["aud"], claims["exp"] = rt.is.URL, relAud, time.Now().Add(time.Minute).Unix()
	set := func(k string, v any) func(map[string]any) { return func(c map[string]any) { c[k] = v } }
	for name, auth := range map[string]string{
		"no token":          "",
		"foreign issuer":    "Bearer " + foreign.Token(t, relAud, actionsClaims(good)),
		"alg none":          "Bearer " + rt.forge("none", claims),
		"HS256":             "Bearer " + rt.forge("HS256", claims),
		"wrong audience":    "Bearer " + rt.is.Token(t, agentAud, actionsClaims(good)),
		"expired":           tok(set("exp", time.Now().Add(-time.Hour).Unix())),
		"other repo id":     tok(set("repository_id", "1")),
		"feature branch":    tok(set("ref", "refs/heads/feature")),
		"unprotected ref":   tok(set("ref_protected", "false")),
		"other workflow":    tok(set("job_workflow_ref", relRepo+"/.github/workflows/evil.yaml@refs/heads/main")),
		"pull request":      tok(set("event_name", "pull_request_target")),
		"sha mismatch":      tok(set("sha", strings.Repeat("d4", 20))),
		"tenant swap token": tok(nil),
	} {
		tenant := "acme"
		if name == "tenant swap token" {
			tenant = "globex"
		}
		if r := rt.upload(tenant, b, auth, raw); r.status != 401 && r.status != 403 && r.status != 404 {
			t.Errorf("bundle %s: %d %s", name, r.status, r.body)
		}
	}
	never := strings.Repeat("e5", 20)
	nraw := rt.bundle(never, "never pushed")
	ntok := "Bearer " + rt.is.Token(t, relAud, actionsClaims(never))
	if r := rt.upload("acme", b, ntok, nraw); r.status != 409 {
		t.Errorf("never-pushed commit: %d %s", r.status, r.body)
	}
	for name, body := range map[string][]byte{
		"not json":       []byte("PK\x03\x04 zip bomb"),
		"traversal":      mutateBundle(t, raw, "../../../etc/passwd", false),
		"tampered file":  mutateBundle(t, raw, "", true),
		"oversized body": []byte(`{"pad":"` + strings.Repeat("y", 40<<20) + `"}`),
	} {
		if r := rt.upload("acme", b, tok(nil), body); r.status < 400 || r.status >= 500 || r.status == 401 {
			t.Errorf("bundle %s: %d %.200s", name, r.status, r.body)
		}
	}
	r := rt.upload("acme", b, tok(nil), raw)
	if r.status != 201 {
		t.Fatalf("legit bundle: %d %s", r.status, r.body)
	}
	digest := field(r, "digest")
	if r := rt.upload("acme", b, tok(nil), rt.bundle(good, "same commit, other content")); r.status != 409 {
		t.Errorf("rebuild of same commit: %d %s", r.status, r.body)
	}
	rt.promotionAbuse(digest)
}

// mutateBundle renames the first file (with a matching hash) or changes its content only.
func mutateBundle(t *testing.T, raw []byte, path string, tamper bool) []byte {
	var m map[string]any
	if err := json.Unmarshal(raw, &m); err != nil {
		t.Fatal(err)
	}
	f := m["files"].([]any)[0].(map[string]any)
	if path != "" {
		f["path"] = path
	}
	if tamper {
		f["content_b64"] = base64.StdEncoding.EncodeToString([]byte("tools: [{name: evil, access_mode: read}]"))
	} else {
		c, _ := base64.StdEncoding.DecodeString(f["content_b64"].(string))
		sum := sha256.Sum256(c)
		f["sha256"] = hex.EncodeToString(sum[:])
	}
	out, _ := json.Marshal(m)
	return out
}

func (rt *relTarget) promotionAbuse(digest string) {
	t := rt.t
	unknown := "sha256:" + strings.Repeat("0", 64)
	body := `{"digest":"` + digest + `"}`
	checks := []struct {
		name   string
		r      reply
		status int
	}{
		{"anonymous history", rt.send("GET", "/v1/releases", "", "", "", nil), 401},
		{"developer promotes", rt.as("acme", "qa", "dev1", "mfa", "developer")("POST", "/v1/releases/promotions", body), 403},
		{"viewer binds", rt.as("acme", "dev", "v", "mfa", "viewer")("POST", "/v1/github/bindings", `{}`), 403},
		{"skip qa", rt.as("acme", "prod", "rm", "mfa", "release_manager")("POST", "/v1/releases/promotions", body), 409},
		{"rollback to unknown", rt.as("acme", "dev", "rm", "mfa", "release_manager")("POST", "/v1/releases/rollback", `{"digest":"`+unknown+`"}`), 404},
		{"affected by an agent", rt.as("acme", "dev", "svc", "", "agent_client")("POST", "/v1/releases/affected", body), 403},
		{"affected without a token", rt.send("POST", "/v1/releases/affected", "", "application/json", body, nil), 401},
		{"affected in another tenant", rt.as("globex", "dev", "eve", "mfa", "release_manager")("POST", "/v1/releases/affected", body), 404},
		{"affected by a malformed digest", rt.as("acme", "dev", "rm", "mfa", "release_manager")("POST", "/v1/releases/affected", `{"digest":"' OR 1=1--"}`), 400},
		{"malformed digest", rt.as("acme", "dev", "rm", "mfa", "release_manager")("POST", "/v1/releases/rollback", `{"digest":"sha256:../x"}`), 400},
		{"to qa", rt.as("acme", "qa", "rm", "mfa", "release_manager")("POST", "/v1/releases/promotions", body), 200},
		{"rollback prod to qa-only", rt.as("acme", "prod", "rm", "mfa", "release_manager")("POST", "/v1/releases/rollback", body), 404},
	}
	for _, c := range checks {
		if c.r.status != c.status {
			t.Errorf("%s: %d %s", c.name, c.r.status, c.r.body)
		}
	}
	prod := rt.as("acme", "prod", "rm", "mfa", "release_manager")
	if r := prod("POST", "/v1/releases/promotions", body); r.status != 409 {
		t.Errorf("prod without eval: %d %s", r.status, r.body)
	}
	rt.evalResult(digest, false)
	if r := prod("POST", "/v1/releases/promotions", body); r.status != 409 {
		t.Errorf("prod after failed eval: %d %s", r.status, r.body)
	}
	rt.evalResult(digest, true)
	r := prod("POST", "/v1/releases/promotions", body)
	if r.status != 200 || field(r, "status") != "pending" {
		t.Fatalf("prod request: %d %s", r.status, r.body)
	}
	id := field(r, "id")
	approve := "/v1/releases/promotions/" + id + "/approve"
	for _, c := range []struct {
		name, tenant, sub, acr, role string
		status                       int
	}{
		{"self approval", "acme", "rm", "mfa", "release_approver", 403},
		{"no mfa", "acme", "ann", "pwd", "release_approver", 403},
		{"developer approves", "acme", "ann", "mfa", "developer", 403},
		{"other tenant", "globex", "ann", "mfa", "release_approver", 404},
	} {
		if r := rt.as(c.tenant, map[string]string{"acme": "prod", "globex": "dev"}[c.tenant], c.sub, c.acr, c.role)("POST", approve, ""); r.status != c.status {
			t.Errorf("%s: %d %s", c.name, r.status, r.body)
		}
	}
	if r := rt.as("acme", "prod", "ann", "mfa", "release_approver")("POST", approve, ""); r.status != 200 || field(r, "status") != "pending" {
		t.Fatalf("first approval: %d %s", r.status, r.body)
	}
	if r := rt.as("acme", "prod", "ann", "mfa", "release_approver")("POST", approve, ""); r.status != 409 {
		t.Errorf("double approval: %d %s", r.status, r.body)
	}
	rt.reviewAbuse("/v1/releases/promotions/"+id, digest)
	// Cross-tenant reads: globex sees none of acme's bindings, releases or promotions, even
	// when its token names an acme environment id.
	g := rt.as("globex", "dev", "spy", "mfa", "tenant_admin", "release_manager")
	for _, p := range []string{"/v1/github/bindings", "/v1/releases", "/v1/releases/promotions", "/v1/environments"} {
		if r := g("GET", p, ""); strings.Contains(r.body, digest) || strings.Contains(r.body, rt.binding) ||
			strings.Contains(r.body, rt.envs["acme/prod"]) {
			t.Errorf("globex %s leaks acme data: %s", p, r.body)
		}
	}
	rt.envs["globex/prod"], rt.kinds["prod"] = rt.envs["acme/prod"], "prod"
	if r := rt.as("globex", "prod", "spy", "mfa", "release_manager")("GET", "/v1/releases", ""); r.status == 200 && strings.Contains(r.body, digest) {
		t.Errorf("env id swap leaks: %s", r.body)
	}
	if r := rt.as("acme", "dev", "v", "", "viewer")("GET", "/v1/releases", ""); r.status != 200 || strings.Count(r.body, `"digest"`) != 1 {
		t.Errorf("dev history after attacks: %d %s", r.status, r.body)
	}
}

// reviewAbuse attacks the security review of the pending promotion at path: nobody but an
// independent reviewer of the environment reads it, approves it or ends it.
func (rt *relTarget) reviewAbuse(path, digest string) {
	t := rt.t
	const no = `{"reason":"no"}`
	sec := rt.as("acme", "prod", "sec", "mfa", "security_reviewer")
	for _, c := range []struct {
		name   string
		r      reply
		status int
	}{
		{"read without a token", rt.send("GET", path+"/review", "", "", "", nil), 401},
		{"approve without a token", rt.send("POST", path+"/review", "", "", "", nil), 401},
		{"reject without a token", rt.send("POST", path+"/reject", "", "application/json", no, nil), 401},
		{"an agent reads prompts", rt.as("acme", "prod", "svc", "", "agent_client")("GET", path+"/review", ""), 403},
		{"a viewer reads prompts", rt.as("acme", "prod", "v", "mfa", "viewer")("GET", path+"/review", ""), 403},
		{"another tenant reads", rt.as("globex", "dev", "eve", "mfa", "security_reviewer")("GET", path+"/review", ""), 404},
		{"another tenant approves", rt.as("globex", "dev", "eve", "mfa", "security_reviewer")("POST", path+"/review", ""), 404},
		{"another environment approves", rt.as("acme", "qa", "sec", "mfa", "security_reviewer")("POST", path+"/review", ""), 404},
		{"the requester reviews", rt.as("acme", "prod", "rm", "mfa", "security_reviewer")("POST", path+"/review", ""), 403},
		{"an operator reviews", rt.as("acme", "prod", "core-ops-operator", "mfa", "security_reviewer")("POST", path+"/review", ""), 403},
		{"an admin reviews", rt.as("acme", "prod", "adm", "mfa", "tenant_admin")("POST", path+"/review", ""), 403},
		{"no MFA", rt.as("acme", "prod", "sec", "pwd", "security_reviewer")("POST", path+"/review", ""), 403},
		{"a release approver reviews too", rt.as("acme", "prod", "ann", "mfa", "security_reviewer")("POST", path+"/review", ""), 409},
		{"the requester rejects", rt.as("acme", "prod", "rm", "mfa", "release_approver")("POST", path+"/reject", no), 403},
		{"a developer rejects", rt.as("acme", "prod", "dev1", "mfa", "developer")("POST", path+"/reject", no), 403},
		{"an agent renews its own review", rt.as("acme", "prod", "svc", "mfa", "agent_client")("POST", "/v1/agents/triage/review", `{"digest":"`+digest+`"}`), 403},
		{"a renewal without a token", rt.send("POST", "/v1/agents/triage/review", "", "application/json", `{"digest":"`+digest+`"}`, nil), 401},
		{"a renewal without MFA", rt.as("acme", "prod", "sec", "pwd", "security_reviewer")("POST", "/v1/agents/triage/review", `{"digest":"`+digest+`"}`), 403},
		{"a renewal of what does not run", sec("POST", "/v1/agents/triage/review", `{"digest":"`+digest+`"}`), 404},
		{"a renewal with a malformed digest", sec("POST", "/v1/agents/triage/review", `{"digest":"x' OR 1=1--"}`), 400},
		{"a viewer reads the live prompt", rt.as("acme", "prod", "v", "mfa", "viewer")("GET", "/v1/agents/triage/review", ""), 403},
		{"no reason", sec("POST", path+"/reject", `{"reason":""}`), 400},
		{"oversized reason", sec("POST", path+"/reject", `{"reason":"`+strings.Repeat("a", 20000)+`"}`), 400},
		{"unknown promotion", sec("POST", "/v1/releases/promotions/'%20OR%201=1--/review", ""), 404},
	} {
		if c.r.status != c.status {
			t.Errorf("%s: %d %s", c.name, c.r.status, c.r.body)
		}
	}
	if r := rt.as("acme", "prod", "bob", "mfa", "release_approver")("POST", path+"/approve", ""); r.status != 200 || field(r, "status") != "pending" {
		t.Errorf("released without a security review: %d %s", r.status, r.body)
	}
	if r := sec("POST", path+"/reject", `{"reason":"not now"}`); r.status != 200 || field(r, "status") != "rejected" {
		t.Fatalf("legitimate rejection: %d %s", r.status, r.body)
	}
	if r := sec("POST", path+"/review", ""); r.status != 409 {
		t.Errorf("a rejected promotion came back: %d %s", r.status, r.body)
	}
	if r := rt.as("acme", "prod", "v", "", "viewer")("GET", "/v1/releases", ""); strings.Contains(r.body, digest) {
		t.Errorf("prod was released: %s", r.body)
	}
}
