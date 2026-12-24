package a2agw

import (
	"context"
	"errors"
	"testing"

	"github.com/NagaRameshKB/surya/internal/authz"
)

type fakeRecords struct {
	a   authz.Agent
	err error
}

func (f fakeRecords) BuiltIn(context.Context, string) (authz.Agent, error) { return f.a, f.err }

// Where registration is required, a run gets the tools of the reviewed record, not the config's.
func TestRunUsesTheAgentsRecord(t *testing.T) {
	f := newA2A(t)
	peer := f.as("dev", "peer-a", "developer")
	rec := authz.Agent{Name: "triage", Tools: []string{"demo-ops/restart_service"}, ForceHITL: map[string]bool{"demo-ops/restart_service": true}}
	required, report, unknown := rec, rec, authz.Agent{Registration: "required"}
	required.Registration, report.Registration = "required", "report"
	expired := required
	expired.Unreviewed = true
	for _, c := range []struct {
		name    string
		records Records
		code    int
		tool    string
	}{
		{"required", fakeRecords{a: required}, 200, "demo-ops/restart_service"},
		{"report", fakeRecords{a: report}, 200, "demo-ops/read_metrics"},
		{"review expired", fakeRecords{a: expired}, 403, ""},
		{"not registered", fakeRecords{a: unknown}, 403, ""},
		{"edited record", fakeRecords{a: authz.Agent{Registration: "report", Tampered: true}}, 403, ""},
		{"registry down", fakeRecords{err: errors.New("down")}, 503, ""},
	} {
		f.srv.Records, f.runs.started = c.records, nil
		code, out := f.do(peer, "POST", "/message:send", msg, "1.0")
		if code != c.code {
			t.Errorf("%s: %d %v", c.name, code, out)
			continue
		}
		if code != 200 {
			if len(f.runs.started) != 0 {
				t.Errorf("%s: a run started", c.name)
			}
			continue
		}
		in := f.runs.started[0]
		if len(in.AllowedTools) != 1 || in.AllowedTools[0] != c.tool || len(in.ForceHitlTools) != 1 || in.ForceHitlTools[0] != c.tool {
			t.Errorf("%s: allowed %v, forced %v", c.name, in.AllowedTools, in.ForceHitlTools)
		}
	}
}
