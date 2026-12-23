package release_test

import (
	"strings"
	"testing"

	"github.com/NagaRameshKB/surya/internal/registry/agents"
	"github.com/NagaRameshKB/surya/internal/release"
)

// needs is a pack whose agent uses tool of another pack, reviewed as digest.
func needs(name, agent, tool, digest string) map[string]string {
	p := pack(name, agent, "own/read")
	p["pack.yaml"] += "requires: [{tool: " + tool + ", digest: '" + digest + "'}]\n"
	p["agents/a.yaml"] = strings.Replace(p["agents/a.yaml"], "tools: [", "tools: [{tool: "+tool+"}, ", 1)
	return p
}

func (f *fixture) digest(t *testing.T, env, tool string) string {
	t.Helper()
	got, err := f.svc.Tools.Lookup(f.as(env, "v", "", "viewer"), tool)
	if err != nil {
		t.Fatal(err)
	}
	return got.Reviewed().Digest
}

func edit(p map[string]string, file, from, to string) map[string]string {
	p[file] = strings.Replace(p[file], from, to, 1)
	return p
}

// A pack uses another team's tool under the manifest it was reviewed with, and the owning team
// sees whom a change would hit before it promotes.
func TestPackRequiresAnothersTool(t *testing.T) {
	f := newFixture(t)
	pay, ops := f.team(t, 7001, "acme/payments"), f.team(t, 7002, "acme/support")
	conflict := func(n int, files map[string]string, want string) {
		t.Helper()
		_, err := ops.submit(t, n, files)
		is(t, err, release.ErrConflict)
		if !strings.Contains(err.Error(), want) {
			t.Fatalf("%v, want %q", err, want)
		}
	}
	zero := "sha256:" + strings.Repeat("0", 64)
	conflict(1, needs("support", "helper", "pay/read", zero), "is not released here")
	p1 := pay.ship(t, 2, pack("payments", "refunds", "pay/read"))
	conflict(3, needs("support", "helper", "pay/read", zero), "was reviewed as "+zero)
	d := f.digest(t, "dev", "pay/read")
	s1 := ops.ship(t, 4, needs("support", "helper", "pay/read", d))

	list, err := (&agents.Registry{DB: f.db.App, Keys: f.svc.Trusted}).List(f.as("dev", "v", "", "viewer"))
	if err != nil {
		t.Fatal(err)
	}
	for _, a := range list {
		if a.Name == "helper" && (!a.Verified || a.Tools[0].Reviewed == nil || a.Tools[0].Reviewed.Digest != d || a.Tools[1].Reviewed != nil) {
			t.Fatalf("the signed record does not keep the reviewed tool: %+v", a.Tools)
		}
	}
	// Promotion checks the target environment, where the owner has not released yet.
	rm := f.as("qa", "rm", "mfa", "release_manager")
	_, err = f.svc.Promote(rm, s1)
	is(t, err, release.ErrConflict)
	if _, err := f.svc.Promote(rm, p1); err != nil {
		t.Fatal(err)
	}
	if _, err := f.svc.Promote(rm, s1); err != nil {
		t.Fatal(err)
	}
	if _, p, _, err := f.svc.Current(rm, s1); err != nil || p.Tools["pay/read"].AccessMode != "read" {
		t.Fatalf("the evaluation does not know the shared tool's risk: %+v %v", p, err)
	}

	tight := pay.ship(t, 5, edit(pack("payments", "refunds", "pay/read"), "tools/t.yaml", "requires_hitl: false", "requires_hitl: true"))
	if got, err := f.svc.Affected(rm, tight); err != nil || len(got) != 0 {
		t.Fatalf("tightening the risk hits %v %v", got, err)
	}
	changed := pay.ship(t, 6, edit(pack("payments", "refunds", "pay/read"), "tools/t.yaml", "Reads refund requests", "Reads and mails refund requests"))
	want := release.Affected{Agent: "helper", Pack: "support", Tool: "pay/read"}
	if got, err := f.svc.Affected(rm, changed); err != nil || len(got) != 1 || got[0] != want {
		t.Fatalf("affected %v %v", got, err)
	}
	if pr, err := f.svc.Promote(rm, changed); err != nil || len(pr.Affected) != 1 || pr.Affected[0] != want {
		t.Fatalf("promotion says %+v %v", pr, err)
	}
	if _, err := f.svc.Promote(rm, pay.ship(t, 7, empty("payments"))); err != nil {
		t.Fatal(err)
	}
	_, _, _, err = f.svc.Current(rm, s1) // the tool is gone, so this release cannot be evaluated
	is(t, err, release.ErrGate)
	_, err = f.svc.Affected(f.as("qa", "x", "", "agent_client"), changed)
	is(t, err, release.ErrForbidden)
	_, err = f.svc.Affected(rm, zero)
	is(t, err, release.ErrNotFound)
}

// A pack cannot require what its own release is about to remove.
func TestPackCannotRequireItsFormerTool(t *testing.T) {
	f := newFixture(t)
	pay := f.team(t, 7001, "acme/payments")
	pay.ship(t, 1, pack("payments", "refunds", "pay/read"))
	_, err := pay.submit(t, 2, needs("payments", "refunds", "pay/read", f.digest(t, "dev", "pay/read")))
	is(t, err, release.ErrConflict)
	if !strings.Contains(err.Error(), "does not belong to another pack") {
		t.Fatal(err)
	}
}
