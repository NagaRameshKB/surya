package release_test

import (
	"context"
	"strconv"
	"strings"
	"testing"

	"github.com/NagaRameshKB/surya/internal/authz"
	"github.com/NagaRameshKB/surya/internal/registry/agents"
	"github.com/NagaRameshKB/surya/internal/registry/prompts"
	"github.com/NagaRameshKB/surya/internal/registry/tools"
	"github.com/NagaRameshKB/surya/internal/release"
	"github.com/NagaRameshKB/surya/internal/release/bundle"
	"github.com/NagaRameshKB/surya/internal/release/github"
)

// team is a second repository with its own pack in the fixture's tenant.
type team struct {
	f    *fixture
	id   int64
	repo string
	b    release.Binding
}

type teamActions struct{ t *team }

func (a teamActions) Verify(_ context.Context, raw string) (github.Claims, error) {
	c, err := fakeActions{}.Verify(context.Background(), raw)
	c.Repository, c.RepositoryID = a.t.repo, strconv.FormatInt(a.t.id, 10)
	c.JobWorkflowRef = a.t.repo + "/.github/workflows/release.yaml@refs/heads/main"
	return c, err
}

func (f *fixture) team(t *testing.T, id int64, repo string) *team {
	t.Helper()
	b, err := f.svc.Bind(f.as("dev", "admin", "mfa", "tenant_admin"), release.Binding{
		RepositoryID: id, Repository: repo, Branch: "main", Workflow: ".github/workflows/release.yaml",
		PackPath: ".", WebhookSecretEnv: "SURYA_GH_SECRET", DeployEnv: "dev",
	})
	if err != nil {
		t.Fatal(err)
	}
	return &team{f: f, id: id, repo: repo, b: b}
}

// submit pushes and uploads one commit of the team's pack.
func (tm *team) submit(t *testing.T, n int, files map[string]string) (release.Accepted, error) {
	t.Helper()
	body := []byte(`{"ref":"refs/heads/main","after":"` + sha(n) + `","repository":{"id":` + strconv.FormatInt(tm.id, 10) + `,"full_name":"` + tm.repo + `"}}`)
	deliveries++
	id := "00000000-0000-4000-8000-" + strings.Repeat("0", 12-len(strconv.Itoa(deliveries))) + strconv.Itoa(deliveries)
	if _, err := tm.f.svc.Webhook(context.Background(), release.Delivery{
		Tenant: tm.f.tid, Binding: tm.b.ID, Event: "push", ID: id, Signature: github.Sign([]byte(secret), body), Body: body,
	}); err != nil {
		t.Fatal(err)
	}
	raw := map[string][]byte{}
	for p, c := range files {
		raw[p] = []byte(c)
	}
	b, err := bundle.New(tm.id, tm.repo, sha(n), ".", raw)
	if err != nil {
		t.Fatal(err)
	}
	enc, err := b.Encode()
	if err != nil {
		t.Fatal(err)
	}
	svc := *tm.f.svc
	svc.Actions = teamActions{tm}
	return svc.Submit(context.Background(), tm.f.tid, tm.b.ID, "tok:"+sha(n), enc)
}

func (tm *team) ship(t *testing.T, n int, files map[string]string) string {
	t.Helper()
	acc, err := tm.submit(t, n, files)
	if err != nil || acc.Deployed == nil {
		t.Fatalf("%s commit %d: %+v %v", tm.repo, n, acc, err)
	}
	return acc.Digest
}

const record = `purpose: Proposes refunds under human approval.
owner: {team: payments, contact: pay@example.com, operators: [u-1]}
budget: {monthly_limit_micro_usd: 200, per_run_limit_micro_usd: 20}
limits: {max_run_minutes: 60, max_tool_calls: 9}
`

const external = "runtime: external\nartifact: {version: v1, review_url: 'https://example.com/pr/1'}\n"

// pack is a pack with one external agent (no prompt) and one read tool.
func pack(name, agent, tool string) map[string]string {
	return map[string]string{
		"CODEOWNERS":    "* @acme/payments\n",
		"pack.yaml":     "apiVersion: surya.dev/v1\nkind: DomainPack\nname: " + name + "\nversion: 1.0.0\nagents: [agents/a.yaml]\ntools: [tools/t.yaml]\n",
		"agents/a.yaml": "apiVersion: surya.dev/v1\nkind: Agent\nname: " + agent + "\ntools: [{tool: " + tool + "}]\n" + external + record,
		"tools/t.yaml": "apiVersion: surya.dev/v1\nkind: ToolManifest\nname: " + tool + "\nserver: " + endpoint +
			"\ndescription: Reads refund requests.\naccess_mode: read\ndestructive: false\nrequires_hitl: false\ninput_schema: {type: object}\n",
	}
}

func empty(name string) map[string]string {
	return map[string]string{
		"CODEOWNERS": "* @acme/payments\n",
		"pack.yaml":  "apiVersion: surya.dev/v1\nkind: DomainPack\nname: " + name + "\nversion: 1.0.1\nagents: []\ntools: []\n",
	}
}

func (f *fixture) agents(t *testing.T, env string) map[string]bool {
	t.Helper()
	list, err := (&agents.Registry{DB: f.db.App, Keys: f.svc.Trusted}).List(f.as(env, "v", "", "viewer"))
	if err != nil {
		t.Fatal(err)
	}
	out := map[string]bool{}
	for _, a := range list {
		if !a.Verified {
			t.Fatalf("unverified record %s", a.Name)
		}
		out[a.Name] = a.Active
	}
	return out
}

func (f *fixture) toolActive(env, tool string) bool {
	_, err := f.svc.Tools.Lookup(f.as(env, "v", "", "viewer"), tool)
	return err == nil
}

// Two teams release, promote and roll back in the same environments without touching each other.
func TestTwoPacksShareAnEnvironment(t *testing.T) {
	f := newFixture(t)
	pay := f.team(t, 7001, "acme/payments")
	d1 := f.ship(t, 1, "triage v1")
	p1 := pay.ship(t, 3, pack("payments", "refunds", "pay/read"))
	if f.prompt(t, "dev") != "triage v1" || !f.toolActive("dev", "demo-ops/read_metrics") || !f.toolActive("dev", "pay/read") {
		t.Fatal("the second pack's release removed the first pack")
	}
	if got := f.agents(t, "dev"); !got["triage"] || !got["refunds"] {
		t.Fatalf("agents %v", got)
	}
	// An external agent without a prompt has nothing for the prompt registry to load.
	_, err := f.svc.Prompts.Load(f.as("dev", "v", "", "viewer"), "refunds")
	is(t, err, prompts.ErrNotDeployed)
	rm := f.as("qa", "rm", "mfa", "release_manager")
	for _, d := range []string{d1, p1} { // both are current, though neither is the latest of all
		if pr, err := f.svc.Promote(rm, d); err != nil || pr.Status != "executed" {
			t.Fatalf("promote %s: %+v %v", d, pr, err)
		}
	}
	d2 := f.ship(t, 2, "triage v2")
	if _, err := f.svc.Promote(rm, d2); err != nil {
		t.Fatal(err)
	}
	if _, err := f.svc.Rollback(rm, d1); err != nil {
		t.Fatal(err)
	}
	if _, err = f.svc.Rollback(rm, p1); err == nil {
		t.Fatal("rolled back to the pack's current release")
	}
	is(t, err, release.ErrConflict)
	if f.prompt(t, "qa") != "triage v1" || !f.toolActive("qa", "pay/read") || !f.agents(t, "qa")["refunds"] {
		t.Fatal("a rollback of one pack changed the other")
	}
	if _, p, _, err := f.svc.Current(rm, p1); err != nil || p.Name != "payments" {
		t.Fatalf("current %+v %v", p, err)
	}
	_, _, _, err = f.svc.Current(rm, d2)
	is(t, err, release.ErrGate)
	hist, err := f.svc.History(rm)
	if err != nil || len(hist) != 4 {
		t.Fatalf("%+v %v", hist, err)
	}
	cur := map[string]string{}
	for _, r := range hist {
		if r.Current {
			cur[r.Pack] += r.Action + " " + r.Digest
		}
	}
	if len(cur) != 2 || cur["payments"] != "promote "+p1 || cur["core-ops-demo"] != "rollback "+d1 {
		t.Fatalf("current releases %v", cur)
	}
	// An empty pack retires what the pack had, and nothing else.
	az, err := authz.New(context.Background())
	if err != nil {
		t.Fatal(err)
	}
	logins := &agents.Logins{Registry: &agents.Registry{DB: f.db.App, Keys: f.svc.Trusted}, Authz: az, Issuer: "https://idp", KeyID: f.svc.KeyID, Key: f.svc.Key}
	if _, err := logins.Bind(f.as("dev", "admin", "mfa", "tenant_admin"), "refunds", "", "svc-refunds"); err != nil {
		t.Fatal(err)
	}
	pay.ship(t, 4, empty("payments"))
	if got := f.agents(t, "dev"); got["refunds"] || !got["triage"] || f.toolActive("dev", "pay/read") || !f.toolActive("dev", "demo-ops/read_metrics") {
		t.Fatalf("after retiring: %v", got)
	}
	if left, err := logins.List(f.as("dev", "v", "", "viewer"), "refunds"); err != nil || len(left) != 0 {
		t.Fatalf("a retired agent kept its logins: %+v %v", left, err)
	}
	_, err = f.svc.Tools.Lookup(f.as("dev", "v", "", "viewer"), "pay/read")
	is(t, err, tools.ErrQuarantined)
}

func TestNamesHaveOneOwner(t *testing.T) {
	f := newFixture(t)
	f.ship(t, 1, "")
	pay := f.team(t, 7001, "acme/payments")
	for name, c := range map[string]struct {
		files map[string]string
		want  string
	}{
		"pack":  {pack("core-ops-demo", "refunds", "pay/read"), `pack name "core-ops-demo" belongs to another repository`},
		"agent": {pack("payments", "triage", "pay/read"), `agent name "triage" belongs to another repository`},
		"tool":  {pack("payments", "refunds", "demo-ops/restart_service"), `tool "demo-ops/restart_service" is already released here by pack "core-ops-demo"`},
	} {
		n := map[string]int{"pack": 4, "agent": 5, "tool": 6}[name]
		_, err := pay.submit(t, n, c.files)
		is(t, err, release.ErrConflict)
		if !strings.Contains(err.Error(), c.want) {
			t.Errorf("%s: %v", name, err)
		}
	}
	tool, err := f.svc.Tools.Lookup(f.as("dev", "v", "", "viewer"), "demo-ops/restart_service")
	if err != nil || !tool.Gated() { // the refused pack declared it as a read tool
		t.Fatalf("tool taken over: %+v %v", tool, err)
	}
	if got := f.agents(t, "dev"); !got["triage"] || len(got) != 1 {
		t.Fatalf("agents %v", got)
	}
}

// Renaming a pack replaces the old one; its repository keeps the agent names.
func TestRenamedPackReplacesTheOldOne(t *testing.T) {
	f := newFixture(t)
	pay := f.team(t, 7001, "acme/payments")
	old := pay.ship(t, 3, pack("payments", "refunds", "pay/read"))
	pay.ship(t, 4, pack("money", "refunds", "pay/list"))
	if got := f.agents(t, "dev"); !got["refunds"] || f.toolActive("dev", "pay/read") || !f.toolActive("dev", "pay/list") {
		t.Fatalf("rename: %v", got)
	}
	_, err := f.svc.Promote(f.as("qa", "rm", "mfa", "release_manager"), old)
	is(t, err, release.ErrGate)
	if _, err := f.svc.Rollback(f.as("dev", "rm", "mfa", "release_manager"), old); err != nil {
		t.Fatal(err)
	}
	if !f.toolActive("dev", "pay/read") || f.toolActive("dev", "pay/list") {
		t.Fatal("rollback across a rename left both packs' tools")
	}
}

func TestSubmitRefusesUnregisteredAgent(t *testing.T) {
	f := newFixture(t)
	fs := files(t, "")
	fs["agents/triage.yaml"] = []byte(strings.Split(string(fs["agents/triage.yaml"]), "purpose:")[0])
	f.push(t, sha(1))
	_, err := f.svc.Submit(context.Background(), f.tid, f.b.ID, "tok:"+sha(1), encode(t, sha(1), fs))
	is(t, err, release.ErrInvalid)
	var why string
	if err := f.db.Admin.QueryRow(context.Background(), `SELECT payload::json->>'reason' FROM surya.audit_records
		WHERE event_type = 'release.bundle_rejected'`).Scan(&why); err != nil || !strings.Contains(why, "missing purpose, owner, budget, limits") {
		t.Fatalf("%q %v", why, err)
	}
}
