package hitl_test

import (
	"context"
	"errors"
	"testing"

	"github.com/jackc/pgx/v5"

	"github.com/NagaRameshKB/surya/internal/orchestrator/hitl"
	"github.com/NagaRameshKB/surya/internal/tenancy"
)

// The people who launched or operate an agent cannot decide its calls (docs/design/
// agent-registration.md, section 9), whichever run the call came from.
func TestAgentsOwnTeamCannotDecide(t *testing.T) {
	e := newEnv(t)
	const run = "11111111-2222-4333-8444-555555555555"
	if _, err := e.db.Admin.Exec(context.Background(), `INSERT INTO surya.agent_runs (tenant_id, environment_id, id, agent, requested_by, state, kind, launched_by)
		VALUES ($1, $2, $3, 'refunds', 'svc', 'TASK_STATE_WORKING', 'client', 'lena')`, e.tid, e.envs["dev"], run); err != nil {
		t.Fatal(err)
	}
	bot := tenancy.WithAgent(e.as("dev", "dev", "svc", "", "agent_client"), "refunds")
	request := func(runID string) string {
		t.Helper()
		id, err := e.st.Request(bot, "s", "s/pay", digest, "svc", runID, nil)
		if err != nil {
			t.Fatal(err)
		}
		return id
	}
	decide := func(who, id string) error {
		_, err := e.st.Decide(e.as("dev", "dev", who, "mfa", "hitl_reviewer"), id, true, "")
		return err
	}
	launched := request(run)
	if err := decide("bob", launched); !errors.Is(err, hitl.ErrForbidden) {
		t.Fatalf("decided although the operators are unknown: %v", err)
	}
	down := errors.New("record does not verify")
	e.st.Operators = func(context.Context, pgx.Tx, string) ([]string, error) { return nil, down }
	if err := decide("bob", launched); !errors.Is(err, down) {
		t.Fatalf("decided on an unreadable record: %v", err)
	}
	e.st.Operators = func(_ context.Context, _ pgx.Tx, agent string) ([]string, error) {
		if agent != "refunds" {
			t.Errorf("asked for %q", agent)
		}
		return []string{"olga"}, nil
	}
	service := request("") // no run and no launcher named: the operators are still excluded
	for who, id := range map[string]string{"lena": launched, "olga": launched, "svc": service} {
		if err := decide(who, id); !errors.Is(err, hitl.ErrForbidden) {
			t.Errorf("%s decided: %v", who, err)
		}
	}
	if err := decide("olga", service); !errors.Is(err, hitl.ErrForbidden) {
		t.Errorf("an operator decided a service run: %v", err)
	}
	a, err := e.st.Get(e.as("dev", "dev", "bob", "mfa", "hitl_reviewer"), launched)
	if err != nil || a.Agent != "refunds" || a.LaunchedBy != "lena" {
		t.Fatalf("the reviewer does not see who is behind it: %+v %v", a, err)
	}
	if err := decide("bob", launched); err != nil {
		t.Fatal(err)
	}
}
