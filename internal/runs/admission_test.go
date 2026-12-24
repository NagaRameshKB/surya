package runs_test

import (
	"context"
	"errors"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	suryav1 "github.com/NagaRameshKB/surya/gen/go/surya/v1"
	"github.com/NagaRameshKB/surya/internal/authz"
	"github.com/NagaRameshKB/surya/internal/runs"
)

// open admits every run.
type open struct{}

func (open) Halted(context.Context) error { return nil }

func (open) Check(context.Context, suryav1.TelemetryKind, string, string, string, []string) error {
	return nil
}

type halted struct{ open }

func (halted) Halted(context.Context) error { return errors.New("halted") }

type throttled struct{ kinds *[]suryav1.TelemetryKind }

func (g throttled) Check(_ context.Context, k suryav1.TelemetryKind, _, _, _ string, _ []string) error {
	*g.kinds = append(*g.kinds, k)
	return errors.New("too many runs")
}

// The kill switch and the governor's run-start limit hold for client runs too.
func TestRegisterAsksKillSwitchAndGovernor(t *testing.T) {
	e := newEnv(t)
	bot := e.as("dev", "svc", "agent_client")
	kinds := []suryav1.TelemetryKind{}
	for name, c := range map[string]struct {
		halt   runs.Halter
		gov    runs.Governor
		want   error
		status int
	}{
		"halted":      {halted{}, open{}, runs.ErrHalted, 503},
		"throttled":   {open{}, throttled{&kinds}, runs.ErrThrottled, 429},
		"not wired":   {nil, nil, runs.ErrUnavailable, 503},
		"no governor": {open{}, nil, runs.ErrUnavailable, 503},
	} {
		e.st.Halt, e.st.Governor = c.halt, c.gov
		if _, err := e.st.Register(bot, "w", "", runs.Launch{Mode: runs.LaunchService}); !errors.Is(err, c.want) {
			t.Errorf("%s: %v", name, err)
		}
		mux := http.NewServeMux()
		e.st.Routes(mux, func(h http.Handler) http.Handler {
			return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) { h.ServeHTTP(w, r.WithContext(bot)) })
		})
		rec := httptest.NewRecorder()
		mux.ServeHTTP(rec, httptest.NewRequest("POST", "/v1/runs", strings.NewReader(`{"agent":"w"}`)))
		if rec.Code != c.status {
			t.Errorf("%s: %d", name, rec.Code)
		}
	}
	if len(kinds) != 2 || kinds[0] != suryav1.TelemetryKind_TELEMETRY_KIND_RUN_START {
		t.Errorf("governor asked about %v", kinds)
	}
	if n := e.count(t, `SELECT count(*) FROM surya.agent_runs`); n != 0 {
		t.Fatalf("%d refused runs exist", n)
	}
}

func TestRegisterChecksTheReviewedVersion(t *testing.T) {
	e := newEnv(t)
	az, err := authz.New(context.Background())
	if err != nil {
		t.Fatal(err)
	}
	a := authz.Agent{Registration: "required", Name: "refunds", External: true, Version: "sha256:abc"}
	az.Agents = func(context.Context) (authz.Agent, error) { return a, nil }
	e.st.Authz = az
	bot := e.as("dev", "svc", "agent_client")
	for _, v := range []string{"", "sha256:other"} {
		if _, err := e.st.Register(bot, "", v, runs.Launch{Mode: runs.LaunchService}); !errors.Is(err, runs.ErrForbidden) {
			t.Errorf("version %q: %v", v, err)
		}
	}
	if _, err := e.st.Register(bot, "", strings.Repeat("v", 257), runs.Launch{Mode: runs.LaunchService}); !errors.Is(err, runs.ErrBadRequest) {
		t.Errorf("oversized version: %v", err)
	}
	r, err := e.st.Register(bot, "", "sha256:abc", runs.Launch{Mode: runs.LaunchService})
	if err != nil {
		t.Fatal(err)
	}
	if n := e.count(t, `SELECT count(*) FROM surya.audit_records WHERE event_type = 'run.register'
		AND payload::jsonb->>'run_id' = $1 AND payload::jsonb->>'version' = 'sha256:abc'`, r.ID); n != 1 {
		t.Fatalf("version not in the audit record")
	}
	if _, err := e.st.Register(bot, "", "sha256:abc", runs.Launch{}); !errors.Is(err, runs.ErrBadRequest) {
		t.Fatalf("nobody said who launched it: %v", err)
	}
	a.Registration = "report"
	if _, err := e.st.Register(bot, "", "sha256:other", runs.Launch{Mode: runs.LaunchService}); err != nil {
		t.Fatalf("report environment: %v", err)
	}
}
