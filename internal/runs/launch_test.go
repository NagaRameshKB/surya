package runs_test

import (
	"context"
	"errors"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	"github.com/NagaRameshKB/surya/internal/runs"
	"github.com/NagaRameshKB/surya/internal/tenancy"
)

func TestLauncherIsProvenByTheirToken(t *testing.T) {
	e := newEnv(t)
	bot := e.as("dev", "svc", "agent_client")
	tokens := map[string]context.Context{
		"ann": e.as("dev", "ann", "developer"), "prod-ann": e.as("prod", "ann", "developer"),
		"bot": bot, "bot2": e.as("dev", "svc2", "agent_client"),
	}
	person := func(tok string) runs.Launch { return runs.Launch{Mode: runs.LaunchPerson, Token: tok} }
	if _, err := e.st.Register(bot, "w", "", person("ann")); !errors.Is(err, runs.ErrUnavailable) {
		t.Fatalf("no way to verify the launcher: %v", err)
	}
	e.st.Verify = func(_ context.Context, raw string) (tenancy.Principal, error) {
		if c, ok := tokens[raw]; ok {
			return tenancy.From(c)
		}
		return tenancy.Principal{}, errors.New("bad signature")
	}
	for name, c := range map[string]struct {
		l    runs.Launch
		want error
	}{
		"forged token":       {person("eve"), runs.ErrForbidden},
		"other environment":  {person("prod-ann"), runs.ErrForbidden},
		"the agent itself":   {person("bot"), runs.ErrForbidden},
		"another agent":      {person("bot2"), runs.ErrForbidden},
		"person, no token":   {person(""), runs.ErrBadRequest},
		"service with token": {runs.Launch{Mode: runs.LaunchService, Token: "ann"}, runs.ErrBadRequest},
		"token, no launch":   {runs.Launch{Token: "ann"}, runs.ErrBadRequest},
		"unknown launch":     {runs.Launch{Mode: "cron"}, runs.ErrBadRequest},
	} {
		if _, err := e.st.Register(bot, "w", "", c.l); !errors.Is(err, c.want) {
			t.Errorf("%s: %v, want %v", name, err, c.want)
		}
	}
	if n := e.count(t, `SELECT count(*) FROM surya.agent_runs`); n != 0 {
		t.Fatalf("%d refused runs were stored", n)
	}
	r, err := e.st.Register(bot, "w", "", person("ann"))
	if err != nil {
		t.Fatal(err)
	}
	if n := e.count(t, `SELECT count(*) FROM surya.agent_runs WHERE id = $1 AND launched_by = 'ann' AND requested_by = 'svc'`, r.ID); n != 1 {
		t.Fatal("launcher not stored")
	}
	if n := e.count(t, `SELECT count(*) FROM surya.audit_records WHERE event_type = 'run.register'
		AND payload::jsonb->>'launched_by' = 'ann' AND payload::jsonb->>'launch' = 'person'`); n != 1 {
		t.Fatal("launcher not audited")
	}
	for _, l := range []runs.Launch{{Mode: runs.LaunchService}, {}} { // unstated is fine where registration is not required
		if _, err := e.st.Register(bot, "w", "", l); err != nil {
			t.Fatalf("%+v: %v", l, err)
		}
	}
	if n := e.count(t, `SELECT count(*) FROM surya.agent_runs WHERE launched_by IS NULL`); n != 2 {
		t.Fatalf("%d runs without a launcher, want 2", n)
	}
}

// The agent's developer is told what is wrong with a refused launch, without the token in the answer.
func TestRefusedLaunchSaysWhy(t *testing.T) {
	e := newEnv(t)
	bot, mux := e.as("dev", "svc", "agent_client"), http.NewServeMux()
	e.st.Routes(mux, func(h http.Handler) http.Handler {
		return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) { h.ServeHTTP(w, r.WithContext(bot)) })
	})
	launch := func() *httptest.ResponseRecorder {
		r := httptest.NewRequest("POST", "/v1/runs", strings.NewReader(`{"agent":"w","launch":"person"}`))
		r.Header.Set(runs.LaunchedByHeader, "secret-token")
		w := httptest.NewRecorder()
		mux.ServeHTTP(w, r)
		return w
	}
	check := func(what string, w *httptest.ResponseRecorder, code int) {
		if b := w.Body.String(); w.Code != code || !strings.Contains(b, "oidc.launch_audience") || strings.Contains(b, "secret") {
			t.Errorf("%s: %d %s", what, w.Code, b)
		}
	}
	check("no launch audience", launch(), 503)
	e.st.Verify = func(context.Context, string) (tenancy.Principal, error) {
		return tenancy.Principal{}, errors.New("secret reason")
	}
	check("a login token", launch(), 403)
}
