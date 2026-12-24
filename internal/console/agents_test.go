package console_test

import (
	"context"
	"fmt"
	"maps"
	"strings"
	"testing"
	"time"

	"github.com/jackc/pgx/v5"

	"github.com/NagaRameshKB/surya/internal/registry/agents"
	"github.com/NagaRameshKB/surya/internal/registry/regtest"
	"github.com/NagaRameshKB/surya/internal/registry/signing"
	"github.com/NagaRameshKB/surya/internal/tenancy"
)

const complete = `"purpose":"Reads refund requests.","owner":{"team":"pay","contact":"pay@example.com","operators":["u-1"]},
	"budget":{"monthly_limit_micro_usd":200,"per_run_limit_micro_usd":20},"limits":{"max_run_minutes":60,"max_tool_calls":9},`

const prompt = `"system_prompt":{"ref":"prompts/a.md"},`

func (e *env) register(t *testing.T, name, fields string) {
	t.Helper()
	doc := `{"apiVersion":"surya.dev/v1","kind":"Agent","name":"` + name + `",` + fields + `"tools":[{"tool":"pay/read"}]}`
	regtest.RegisterAgent(t, e.as(e.tid, e.envs["dev"], "rel", "tenant_admin"), e.svc.Registry, e.key, "payments", doc)
}

// The agent list shows every agent with its record: external and built-in, complete or not.
func TestAgentList(t *testing.T) {
	e := newEnv(t)
	e.register(t, "refunds", `"runtime":"external","artifact":{"version":"v1","review_url":"https://example.com/pr/1"},"local_tools":["tax"],`+complete)
	e.register(t, "halfway", prompt)
	e.register(t, "gone", prompt+complete)
	e.register(t, "edited", prompt+complete)
	for _, q := range []string{
		`UPDATE surya.agent_registry SET status = 'retired' WHERE name = 'gone'`,
		`UPDATE surya.agent_registry SET record = replace(record, 'refund', 'any') WHERE name = 'edited'`,
		`INSERT INTO surya.agent_deployments (tenant_id, environment_id, agent, commit_sha, bundle_digest, prompt_sha256)
			SELECT tenant_id, id, a, repeat('c', 40), 'sha256:' || repeat('b', 64), repeat('d', 64)
			FROM surya.environments, unnest(ARRAY['halfway', 'before']) a WHERE id = '` + e.envs["dev"] + `'`,
	} {
		if _, err := e.db.Admin.Exec(context.Background(), q); err != nil {
			t.Fatal(err)
		}
	}
	c, out := do(t, e.as(e.tid, e.envs["dev"], "vic", "viewer"), e.svc, "GET", "/v1/registry/agents", "")
	if c != 200 {
		t.Fatalf("%d %v", c, out)
	}
	got := map[string]map[string]any{}
	var order []string
	for _, a := range out["agents"].([]any) {
		m := a.(map[string]any)
		got[m["agent"].(string)] = m
		order = append(order, m["agent"].(string)+" "+m["status"].(string)+" "+m["runtime"].(string))
	}
	want := "before unregistered builtin,edited unverified unknown,gone retired builtin,halfway unregistered builtin,refunds registered external"
	if strings.Join(order, ",") != want {
		t.Fatalf("got %v", order)
	}
	r := got["refunds"]
	if r["purpose"] != "Reads refund requests." || r["owner"].(map[string]any)["team"] != "pay" || r["pack"] != "payments" ||
		r["budget"].(map[string]any)["monthly_limit_micro_usd"] != float64(200) || fmt.Sprint(r["local_tools"]) != "[tax]" {
		t.Errorf("record %v", r)
	}
	if h := got["halfway"]; fmt.Sprint(h["missing"]) != "[purpose owner budget limits]" || h["prompt_sha256"] != strings.Repeat("d", 64) {
		t.Errorf("incomplete record %v", h)
	}
	if fmt.Sprint(got["before"]["missing"]) != "[purpose owner budget limits]" {
		t.Errorf("deployed before registration: %v", got["before"])
	}
	if s := fmt.Sprint(got["edited"]); strings.Contains(s, "requests") || strings.Contains(s, "pay") {
		t.Errorf("an edited record's content is shown: %s", s)
	}
	if c, out := do(t, e.as(e.tid, e.envs["prod"], "vic", "viewer"), e.svc, "GET", "/v1/registry/agents", ""); c != 200 || len(out["agents"].([]any)) != 0 {
		t.Errorf("another environment: %d %v", c, out)
	}
}

func TestStudioRefusesUnregisteredAgent(t *testing.T) {
	e := newEnv(t)
	files := draft(t)
	files["agents/triage.yaml"] = strings.Split(files["agents/triage.yaml"], "purpose:")[0]
	body := `{"files":{`
	for p, c := range files {
		body += fmt.Sprintf("%q:%q,", p, c)
	}
	body = strings.TrimSuffix(body, ",") + `}}`
	c, out := do(t, e.as(e.tid, e.envs["dev"], "dev1", "developer"), e.svc, "POST", "/v1/studio/validate", body)
	if c != 422 || !strings.Contains(fmt.Sprint(out["errors"]), "missing purpose, owner, budget, limits") {
		t.Fatalf("%d %v", c, out)
	}
}

// In prod the list says how each agent's security review stands; an edited one is none.
func TestAgentListShowsReviews(t *testing.T) {
	e := newEnv(t)
	prod := tenancy.WithPrincipal(context.Background(), tenancy.Principal{
		Issuer: "https://idp", Subject: "vic", TenantID: e.tid, EnvironmentID: e.envs["prod"], EnvKind: "prod", Roles: []string{"viewer"},
	})
	now := time.Now()
	for name, at := range map[string]time.Time{
		"fresh": now, "due": now.AddDate(-1, 0, 10), "expired": now.AddDate(-1, 0, -1), "edited": now, "never": {},
	} {
		doc := `{"apiVersion":"surya.dev/v1","kind":"Agent","name":"` + name + `",` + prompt + complete + `"tools":[]}`
		regtest.RegisterAgent(t, prod, e.svc.Registry, e.key, "payments", doc)
		if at.IsZero() {
			continue
		}
		if err := tenancy.WithTx(prod, e.db.App, func(tx pgx.Tx) error {
			_, err := e.svc.Registry.RecordReviewTx(prod, tx, agents.Review{
				Agent: name, BundleDigest: "sha256:" + strings.Repeat("b", 64), Outcome: agents.ReviewApproved, Reviewer: "sec", ReviewedAt: at,
			}, regtest.KeyID, signing.Ed25519Private(e.key))
			return err
		}); err != nil {
			t.Fatal(err)
		}
	}
	if _, err := e.db.Admin.Exec(context.Background(), `UPDATE surya.agent_reviews SET reviewer = 'x' WHERE agent = 'edited'`); err != nil {
		t.Fatal(err)
	}
	list, err := e.svc.Agents(prod)
	if err != nil {
		t.Fatal(err)
	}
	got := map[string]string{}
	for _, a := range list {
		got[a.Agent] = a.Review.State
	}
	if want := map[string]string{"fresh": "ok", "due": "due", "expired": "expired", "edited": "none", "never": "none"}; !maps.Equal(got, want) {
		t.Fatalf("got %v, want %v", got, want)
	}
}
