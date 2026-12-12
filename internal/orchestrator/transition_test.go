package orchestrator

import (
	"context"
	"testing"

	"github.com/NagaRameshKB/surya/internal/audit"
	"github.com/NagaRameshKB/surya/internal/testpg"
)

func TestTransitionMirrorsA2ATaskAndAudits(t *testing.T) {
	db := testpg.New(t)
	tid, envs := db.Seed(t, "acme", map[string]string{"dev": "dev"})
	bg := context.Background()
	var id string
	if err := db.Admin.QueryRow(bg, `INSERT INTO surya.a2a_tasks (tenant_id, environment_id, agent, requested_by, state)
		VALUES ($1, $2, 'triage', 'peer', 'TASK_STATE_SUBMITTED') RETURNING id::text`, tid, envs["dev"]).Scan(&id); err != nil {
		t.Fatal(err)
	}
	a := &Activities{Audit: audit.Recorder{DB: db.App}, DB: db.App}
	s := Scope{RunID: id, Agent: "triage", TenantID: tid, EnvironmentID: envs["dev"], EnvKind: "dev", RequestedBy: "peer"}
	for _, st := range []TransitionInput{
		{Scope: s, State: StateWorking},
		{Scope: s, State: StateCompleted, Answer: "done"},
		{Scope: s, State: StateFailed, Detail: "late"},
	} {
		if err := a.Transition(bg, st); err != nil {
			t.Fatal(err)
		}
	}
	var state, answer string
	_ = db.Admin.QueryRow(bg, `SELECT state, answer FROM surya.a2a_tasks WHERE id = $1`, id).Scan(&state, &answer)
	if state != StateCompleted || answer != "done" {
		t.Fatalf("terminal state overwritten: %s %q", state, answer)
	}
	var n int
	_ = db.Admin.QueryRow(bg, `SELECT count(*) FROM surya.audit_records WHERE event_type = 'run.state'
		AND actor = 'surya://orchestrator#agent:triage'`).Scan(&n)
	if n != 3 {
		t.Fatalf("audited %d", n)
	}
	if err := (&Activities{Audit: audit.Recorder{DB: db.App}}).Transition(bg, TransitionInput{Scope: s, State: StateWorking}); err != nil {
		t.Fatal(err)
	}
}
