package runs_test

import (
	"context"
	"errors"
	"fmt"
	"slices"
	"strings"
	"testing"

	"github.com/NagaRameshKB/surya/internal/authz"
	"github.com/NagaRameshKB/surya/internal/runs"
	"github.com/NagaRameshKB/surya/internal/tenancy"
)

type fakeWatch struct {
	err  error
	seen []string
}

func (w *fakeWatch) Started(ctx context.Context, _ authz.Agent, goal string) error {
	w.seen = append(w.seen, fmt.Sprintf("started %s %q", tenancy.RunFrom(ctx), goal))
	return w.err
}

func (w *fakeWatch) Finished(_ context.Context, agent, run, state string) {
	w.seen = append(w.seen, "finished "+agent+" "+run+" "+state)
}

func TestTheSentinelHearsOfEveryRun(t *testing.T) {
	e := newEnv(t)
	w := &fakeWatch{}
	e.st.Watch = w
	bot := e.as("dev", "svc", "agent_client")
	r, err := e.st.Register(bot, "w", "", runs.Launch{Goal: "refund order 1"})
	if err != nil {
		t.Fatal(err)
	}
	if err := e.st.Finish(bot, r.ID, false); err != nil {
		t.Fatal(err)
	}
	if err := e.st.Finish(bot, r.ID, false); err == nil {
		t.Fatal("finished twice")
	}
	want := []string{"started " + r.ID + ` "refund order 1"`, "finished w " + r.ID + " " + runs.StateCompleted}
	if !slices.Equal(w.seen, want) {
		t.Fatalf("heard %q, want %q", w.seen, want)
	}
	if _, err := e.st.Register(bot, "w", "", runs.Launch{Goal: strings.Repeat("x", 16<<10+1)}); !errors.Is(err, runs.ErrBadRequest) {
		t.Fatalf("oversized goal: %v", err)
	}
	w.err = errors.New("db down")
	if _, err := e.st.Register(bot, "w", "", runs.Launch{}); !errors.Is(err, runs.ErrUnavailable) {
		t.Fatalf("a run nobody watches was started: %v", err)
	}
	if n := e.count(t, `SELECT count(*) FROM surya.agent_runs WHERE finished_at IS NULL`); n != 0 {
		t.Fatalf("%d runs left open", n)
	}
}
