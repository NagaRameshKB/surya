package agents_test

import (
	"context"
	"errors"
	"net/http"
	"net/http/httptest"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/NagaRameshKB/surya/internal/authz"
	"github.com/NagaRameshKB/surya/internal/registry/agents"
	"github.com/NagaRameshKB/surya/internal/registry/regtest"
	"github.com/NagaRameshKB/surya/internal/tenancy"
)

const idp = "https://idp.test"

func (f *fixture) who(env, subject, acr string, roles ...string) context.Context {
	return tenancy.WithPrincipal(context.Background(), tenancy.Principal{
		Issuer: idp, Subject: subject, TenantID: f.tid, EnvironmentID: f.envs[env], EnvKind: env, Roles: roles, ACR: acr,
	})
}

func (f *fixture) logins(t *testing.T) *agents.Logins {
	t.Helper()
	az, err := authz.New(context.Background())
	if err != nil {
		t.Fatal(err)
	}
	return &agents.Logins{Registry: f.reg, Authz: az, Issuer: idp, KeyID: regtest.KeyID, Key: f.key}
}

// resolver returns a resolver whose clock the test moves.
func (f *fixture) resolver(setting string) (*agents.Resolver, *time.Time) {
	now := time.Now()
	return &agents.Resolver{
		Registry: f.reg, Now: func() time.Time { return now },
		Setting: func(context.Context, string, string) (string, error) { return setting, nil },
	}, &now
}

func (f *fixture) must(t *testing.T, env, doc string) {
	t.Helper()
	if err := f.register(env, doc); err != nil {
		t.Fatal(err)
	}
}

func (f *fixture) sql(t *testing.T, q string, args ...any) {
	t.Helper()
	if _, err := f.db.Admin.Exec(context.Background(), q, args...); err != nil {
		t.Fatal(err)
	}
}

func TestBindRules(t *testing.T) {
	f := setup(t)
	s := f.logins(t)
	f.must(t, "dev", record)
	f.must(t, "dev", regtest.ExternalAgent("payroll"))
	f.must(t, "dev", strings.NewReplacer(`"runtime":"external",`, "", `"name":"refunds"`, `"name":"triage","system_prompt":{"ref":"prompts/t.md"}`,
		`"local_tools":["tax"],`, "", `,
	"artifact":{"version":"sha256:abc","review_url":"https://example.com/pr/1"}`, "").Replace(record))
	admin := f.who("dev", "ann", "pwd", "tenant_admin")
	l, err := s.Bind(admin, "refunds", "", "svc-refunds")
	if err != nil || l.Status != agents.LoginActive || l.Issuer != idp || l.RequestedBy != "ann" || l.ID == "" || l.CreatedAt.IsZero() {
		t.Fatalf("%+v %v", l, err)
	}
	for name, c := range map[string]struct {
		ctx                    context.Context
		agent, issuer, subject string
		want                   error
	}{
		"another agent's login": {admin, "payroll", idp, "svc-refunds", agents.ErrConflict},
		"unknown agent":         {admin, "nobody", "", "svc-x", agents.ErrNotFound},
		"built-in agent":        {admin, "triage", "", "svc-x", agents.ErrInvalid},
		"no subject":            {admin, "refunds", "", "", agents.ErrInvalid},
		"control characters":    {admin, "refunds", "", "a\nb", agents.ErrInvalid},
		"release manager":       {f.who("dev", "rm", "mfa", "release_manager"), "refunds", "", "svc-x", agents.ErrForbidden},
		"no caller":             {context.Background(), "refunds", "", "svc-x", agents.ErrForbidden},
	} {
		if _, err := s.Bind(c.ctx, c.agent, c.issuer, c.subject); !errors.Is(err, c.want) {
			t.Errorf("%s: %v", name, err)
		}
	}
	if _, err := s.Bind(admin, "refunds", "", "svc-refunds-2"); err != nil {
		t.Fatalf("second login, for rotation: %v", err)
	}
	if _, err := s.Bind(admin, "refunds", "", "svc-refunds-3"); !errors.Is(err, agents.ErrConflict) {
		t.Fatalf("third login: %v", err)
	}
	if err := s.Remove(admin, "payroll", l.ID); !errors.Is(err, agents.ErrNotFound) {
		t.Fatalf("removing through another agent: %v", err)
	}
	if err := s.Remove(f.who("dev", "v", "", "viewer"), "refunds", l.ID); !errors.Is(err, agents.ErrForbidden) {
		t.Fatalf("viewer removed a login: %v", err)
	}
	if err := s.Remove(admin, "refunds", l.ID); err != nil {
		t.Fatal(err)
	}
	list, err := s.List(admin, "refunds")
	if err != nil || len(list) != 1 || list[0].Subject != "svc-refunds-2" || !list[0].Verified {
		t.Fatalf("%+v %v", list, err)
	}
	var n int
	if err := f.db.Admin.QueryRow(context.Background(), `SELECT count(*) FROM surya.audit_records WHERE event_type LIKE 'agent.login_%'`).Scan(&n); err != nil || n != 3 {
		t.Fatalf("audit records %d %v", n, err)
	}
}

func TestProdLoginNeedsASecondPerson(t *testing.T) {
	f := setup(t)
	s := f.logins(t)
	f.must(t, "prod", record)
	ann, bob := f.who("prod", "ann", "mfa", "tenant_admin", "security_reviewer"), f.who("prod", "bob", "mfa", "security_reviewer")
	if _, err := s.Bind(f.who("prod", "ann", "pwd", "tenant_admin"), "refunds", "", "svc"); !errors.Is(err, agents.ErrForbidden) {
		t.Fatalf("bound in prod without MFA: %v", err)
	}
	l, err := s.Bind(ann, "refunds", "", "svc")
	if err != nil || l.Status != agents.LoginPending {
		t.Fatalf("%+v %v", l, err)
	}
	r, _ := f.resolver("required")
	bot := f.who("prod", "svc", "", "agent_client")
	if a, err := r.Lookup(bot); err != nil || a.Name != "" || a.Tampered {
		t.Fatalf("a pending login works: %+v %v", a, err)
	}
	if _, err := s.Confirm(ann, "refunds", l.ID); !errors.Is(err, agents.ErrForbidden) {
		t.Fatalf("confirmed by the requester: %v", err)
	}
	for name, c := range map[string]context.Context{
		"another admin": f.who("prod", "cid", "mfa", "tenant_admin"),
		"an operator":   f.who("prod", "u-1", "mfa", "security_reviewer"),
	} {
		if _, err := s.Confirm(c, "refunds", l.ID); !errors.Is(err, agents.ErrForbidden) {
			t.Fatalf("%s confirmed the login: %v", name, err)
		}
	}
	if l, err = s.Confirm(bob, "refunds", l.ID); err != nil || l.Status != agents.LoginActive || l.ConfirmedBy != "bob" {
		t.Fatalf("%+v %v", l, err)
	}
	if a, err := r.Lookup(bot); err != nil || a.Name != "refunds" || a.Registration != "required" {
		t.Fatalf("%+v %v", a, err)
	}
	if _, err := s.Confirm(bob, "refunds", l.ID); !errors.Is(err, agents.ErrConflict) {
		t.Fatalf("confirmed twice: %v", err)
	}
}

func TestLookup(t *testing.T) {
	f := setup(t)
	s := f.logins(t)
	f.must(t, "dev", record)
	admin := f.who("dev", "ann", "", "tenant_admin")
	l, err := s.Bind(admin, "refunds", "", "svc")
	if err != nil {
		t.Fatal(err)
	}
	bot := f.who("dev", "svc", "", "agent_client")
	r, now := f.resolver("report")
	want := func(what, name string, tampered bool, ctx context.Context) {
		t.Helper()
		if a, err := r.Lookup(ctx); err != nil || a.Name != name || a.Tampered != tampered {
			t.Errorf("%s: %+v %v", what, a, err)
		}
	}
	want("own login", "refunds", false, bot)
	want("another subject", "", false, f.who("dev", "ann", "", "tenant_admin"))
	want("same subject elsewhere", "", false, f.who("prod", "svc", "", "agent_client"))
	want("external agent in process", "", false, f.who("dev", "agent:refunds", "", "agent_runtime"))
	want("unknown in process", "", false, f.who("dev", "agent:ghost", "", "agent_runtime"))
	if err := s.Remove(admin, "refunds", l.ID); err != nil {
		t.Fatal(err)
	}
	want("removed, still cached", "refunds", false, bot)
	*now = now.Add(agents.ResolveTTL)
	want("removed", "", false, bot)

	f.must(t, "dev", regtest.ExternalAgent("payroll"))
	if _, err := s.Bind(admin, "refunds", "", "svc"); err != nil {
		t.Fatal(err)
	}
	f.sql(t, `UPDATE surya.agent_logins SET agent = 'payroll'`)
	want("login row edited to another agent", "", true, bot)
	if list, err := s.List(admin, "payroll"); err != nil || len(list) != 1 || list[0].Verified {
		t.Fatalf("%+v %v", list, err)
	}
	f.sql(t, `UPDATE surya.agent_logins SET agent = 'refunds'`)
	f.sql(t, `UPDATE surya.agent_registry SET record = replace(record, '"max_tool_calls":9', '"max_tool_calls":9999') WHERE name = 'refunds'`)
	want("edited record", "", true, bot)
	f.sql(t, `UPDATE surya.agent_registry SET record = replace(record, '9999', '9') WHERE name = 'refunds'`)
	f.sql(t, `UPDATE surya.agent_registry SET status = 'retired' WHERE name = 'refunds'`)
	want("retired", "", false, bot)

	r.Setting = func(context.Context, string, string) (string, error) { return "", errors.New("down") }
	if _, err := r.Lookup(bot); err == nil {
		t.Error("unknown setting accepted")
	}
	if _, err := r.Lookup(context.Background()); err == nil {
		t.Error("no principal accepted")
	}
	r, _ = f.resolver("required")
	f.db.App.Close()
	if _, err := r.Lookup(bot); err == nil {
		t.Error("lookup answered without a database")
	}
	if _, err := s.Bind(admin, "refunds", "", "x"); !errors.Is(err, agents.ErrUnavailable) {
		t.Errorf("outage reported as %v", err)
	}
}

func TestLoginRoutes(t *testing.T) {
	f := setup(t)
	f.must(t, "prod", record)
	mux := http.NewServeMux()
	ctx := f.who("prod", "ann", "mfa", "tenant_admin")
	f.logins(t).Routes(mux, func(h http.Handler) http.Handler {
		return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) { h.ServeHTTP(w, r.WithContext(ctx)) })
	})
	send := func(method, path, body string) (int, string) {
		rec := httptest.NewRecorder()
		mux.ServeHTTP(rec, httptest.NewRequest(method, path, strings.NewReader(body)))
		return rec.Code, rec.Body.String()
	}
	const base = "/v1/agents/refunds/logins"
	if c, b := send("POST", base, `{"subject":"svc"}`); c != 201 || !strings.Contains(b, `"status":"pending"`) {
		t.Fatalf("%d %s", c, b)
	}
	_, b := send("GET", base, "")
	_, id, _ := strings.Cut(b, `"id":"`)
	id = id[:36]
	for _, c := range []struct {
		method, path, body string
		want               int
	}{
		{"POST", base, `{"subject":"svc","agent":"x"}`, 400},
		{"POST", base, `{"subject":"svc"}`, 409},
		{"POST", "/v1/agents/nobody/logins", `{"subject":"y"}`, 404},
		{"POST", base + "/" + id + "/confirm", "", 403},
		{"POST", base + "/not-an-id/confirm", "", 404},
		{"DELETE", base + "/" + id, "", 200},
		{"DELETE", base + "/" + id, "", 404},
	} {
		if got, b := send(c.method, c.path, c.body); got != c.want {
			t.Errorf("%s %s: %d %s", c.method, c.path, got, b)
		}
	}
	f.db.App.Close()
	if c, b := send("GET", base, ""); c != 503 || strings.Contains(b, "pool") {
		t.Errorf("outage: %d %s", c, b)
	}
}

// What the policy enforces comes from the reviewed record.
func TestLookupCarriesTheRecord(t *testing.T) {
	f := setup(t)
	f.must(t, "dev", record)
	if _, err := f.logins(t).Bind(f.who("dev", "ann", "", "tenant_admin"), "refunds", "", "svc"); err != nil {
		t.Fatal(err)
	}
	r, _ := f.resolver("required")
	a, err := r.Lookup(f.who("dev", "svc", "", "agent_client"))
	if err != nil || !a.Enforced() || !a.External || a.HasPrompt || a.Version != "sha256:abc" ||
		a.MonthMicroUSD != 200 || a.RunMicroUSD != 20 || a.MaxRun != time.Hour || a.MaxToolCalls != 9 || !a.ForceHITL["pay/read"] ||
		!slices.Equal(a.Tools, []string{"pay/read"}) || !slices.Equal(a.Functions, []string{"tax", "pay__read"}) {
		t.Fatalf("%+v %v", a, err)
	}
	if a, err := r.BuiltIn(f.who("dev", "ann", "", "tenant_admin"), "refunds"); err != nil || a.Name != "" {
		t.Fatalf("an external agent is not SURYA's to run: %+v %v", a, err)
	}
	f.must(t, "dev", strings.NewReplacer(`"runtime":"external",`, "", `"name":"refunds"`, `"name":"triage","system_prompt":{"ref":"prompts/t.md"}`,
		`"local_tools":["tax"],`, "", `,
	"artifact":{"version":"sha256:abc","review_url":"https://example.com/pr/1"}`, "").Replace(record))
	if a, err := r.BuiltIn(f.who("dev", "ann", "", "tenant_admin"), "triage"); err != nil || a.Name != "triage" || a.External || !a.HasPrompt {
		t.Fatalf("%+v %v", a, err)
	}
	if _, err := r.BuiltIn(context.Background(), "triage"); err == nil {
		t.Fatal("no caller")
	}
}
