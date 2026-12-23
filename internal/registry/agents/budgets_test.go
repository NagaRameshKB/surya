package agents_test

import (
	"context"
	"errors"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	"github.com/NagaRameshKB/surya/internal/registry/agents"
)

func TestBudgetCanOnlyBeLowered(t *testing.T) {
	f := setup(t)
	f.must(t, "dev", record)
	s := &agents.Budgets{Registry: f.reg, Authz: f.logins(t).Authz}
	admin := f.who("dev", "ann", "", "tenant_admin")
	b, err := s.Get(f.who("dev", "v", "", "viewer"), "refunds")
	if err != nil || b.LimitMicroUSD != 200 || b.ReviewedMicroUSD != 200 || b.SetBy != "" {
		t.Fatalf("%+v %v", b, err)
	}
	f.sql(t, `INSERT INTO surya.agent_budgets SELECT tenant_id, environment_id, name, date_trunc('month', now() AT TIME ZONE 'UTC')::date, 7, 3
		FROM surya.agent_registry`)
	if b, err = s.SetLimit(admin, "refunds", 50); err != nil || b.LimitMicroUSD != 50 || b.ReviewedMicroUSD != 200 ||
		b.SetBy != "ann" || b.SetAt == nil || b.SpentMicroUSD != 7 || b.ReservedMicroUSD != 3 {
		t.Fatalf("%+v %v", b, err)
	}
	if b, err = s.SetLimit(admin, "refunds", 0); err != nil || b.LimitMicroUSD != 0 {
		t.Fatalf("stopping its model calls: %+v %v", b, err)
	}
	for name, c := range map[string]struct {
		ctx   context.Context
		agent string
		limit int64
		want  error
	}{
		"above the reviewed": {admin, "refunds", 201, agents.ErrInvalid},
		"negative":           {admin, "refunds", -1, agents.ErrInvalid},
		"unknown agent":      {admin, "nobody", 1, agents.ErrNotFound},
		"developer":          {f.who("dev", "d", "mfa", "developer"), "refunds", 1, agents.ErrForbidden},
		"the agent itself":   {f.who("dev", "svc", "", "agent_client"), "refunds", 200, agents.ErrForbidden},
		"prod without MFA":   {f.who("prod", "ann", "pwd", "tenant_admin"), "refunds", 1, agents.ErrForbidden},
		"other environment":  {f.who("prod", "ann", "mfa", "tenant_admin"), "refunds", 1, agents.ErrNotFound},
	} {
		if _, err := s.SetLimit(c.ctx, c.agent, c.limit); !errors.Is(err, c.want) {
			t.Errorf("%s: %v", name, err)
		}
	}
	if _, err := s.Get(f.who("dev", "svc", "", "agent_client"), "refunds"); !errors.Is(err, agents.ErrForbidden) {
		t.Errorf("read by an agent: %v", err)
	}
	if b, err = s.SetLimit(admin, "refunds", 200); err != nil || b.LimitMicroUSD != 200 || b.SetBy != "" {
		t.Fatalf("back to the reviewed limit: %+v %v", b, err)
	}
	// A lower reviewed limit wins over an older, higher setting.
	if _, err = s.SetLimit(admin, "refunds", 150); err != nil {
		t.Fatal(err)
	}
	f.must(t, "dev", strings.Replace(record, `"monthly_limit_micro_usd":200`, `"monthly_limit_micro_usd":100`, 1))
	if b, err = s.Get(admin, "refunds"); err != nil || b.LimitMicroUSD != 100 {
		t.Fatalf("%+v %v", b, err)
	}
	f.sql(t, `UPDATE surya.agent_registry SET record = replace(record, '"monthly_limit_micro_usd":100', '"monthly_limit_micro_usd":999')`)
	if _, err := s.SetLimit(admin, "refunds", 500); !errors.Is(err, agents.ErrNotFound) {
		t.Fatalf("an edited record sets the maximum: %v", err)
	}
	var n int
	if err := f.db.Admin.QueryRow(context.Background(), `SELECT count(*) FROM surya.audit_records WHERE event_type = 'agent.budget'`).Scan(&n); err != nil || n != 4 {
		t.Fatalf("audit records %d %v", n, err)
	}
}

func TestBudgetRoutes(t *testing.T) {
	f := setup(t)
	f.must(t, "dev", record)
	mux := http.NewServeMux()
	ctx := f.who("dev", "ann", "", "tenant_admin")
	(&agents.Budgets{Registry: f.reg, Authz: f.logins(t).Authz}).Routes(mux, func(h http.Handler) http.Handler {
		return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) { h.ServeHTTP(w, r.WithContext(ctx)) })
	})
	send := func(method, body string) (int, string) {
		rec := httptest.NewRecorder()
		mux.ServeHTTP(rec, httptest.NewRequest(method, "/v1/agents/refunds/budget", strings.NewReader(body)))
		return rec.Code, rec.Body.String()
	}
	for body, want := range map[string]int{
		`{"limit_micro_usd":50}`: 200, `{}`: 400, `{"limit_micro_usd":201}`: 400, `{"limit_micro_usd":1,"agent":"x"}`: 400, `x`: 400,
	} {
		if c, b := send("PUT", body); c != want {
			t.Errorf("%s: %d %s", body, c, b)
		}
	}
	if c, b := send("GET", ""); c != 200 || !strings.Contains(b, `"limit_micro_usd":50`) {
		t.Fatalf("%d %s", c, b)
	}
	f.db.App.Close()
	if c, b := send("GET", ""); c != 503 || strings.Contains(b, "pool") {
		t.Errorf("outage: %d %s", c, b)
	}
}
