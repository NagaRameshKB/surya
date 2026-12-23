package budget

import (
	"context"
	"errors"
	"sync"
	"testing"

	"github.com/NagaRameshKB/surya/internal/tenancy"
)

// TestPerRunCap (Rule 26): inside a run, spend plus holds never exceed the environment's
// per-run cap, even under concurrency; other runs and non-run calls are unaffected.
func TestPerRunCap(t *testing.T) {
	db, dev, _ := setup(t)
	l := &Ledger{DB: db.App}
	if err := l.SetLimit(dev, 1_000_000); err != nil {
		t.Fatal(err)
	}
	p, _ := tenancy.From(dev)
	if _, err := db.Admin.Exec(context.Background(), `UPDATE surya.environments SET per_run_budget_micro_usd = 1000
		WHERE id = $1`, p.EnvironmentID); err != nil {
		t.Fatal(err)
	}
	run1 := tenancy.WithRun(dev, "run-1")
	r, err := l.Reserve(run1, 600, Agent{})
	if err != nil {
		t.Fatal(err)
	}
	if _, err := l.Reserve(run1, 500, Agent{}); !errors.Is(err, ErrRunCap) || !errors.Is(err, ErrExhausted) {
		t.Fatalf("over the run cap: %v", err)
	}
	if err := l.Settle(run1, r, 100); err != nil { // actual cost frees the rest of the hold
		t.Fatal(err)
	}
	if _, err := l.Reserve(run1, 900, Agent{}); err != nil {
		t.Fatalf("within the cap after settling: %v", err)
	}
	if _, err := l.Reserve(tenancy.WithRun(dev, "run-2"), 1000, Agent{}); err != nil {
		t.Fatalf("another run has its own cap: %v", err)
	}
	if _, err := l.Reserve(dev, 5000, Agent{}); err != nil {
		t.Fatalf("a call outside any run is bounded by the monthly budget only: %v", err)
	}
	var wg sync.WaitGroup
	var ok, capped int
	var mu sync.Mutex
	run3 := tenancy.WithRun(dev, "run-3")
	for range 20 {
		wg.Add(1)
		go func() {
			defer wg.Done()
			_, err := l.Reserve(run3, 100, Agent{})
			mu.Lock()
			defer mu.Unlock()
			switch {
			case err == nil:
				ok++
			case errors.Is(err, ErrRunCap):
				capped++
			default:
				t.Error(err)
			}
		}()
	}
	wg.Wait()
	if ok != 10 || capped != 10 {
		t.Fatalf("concurrent reservations: %d ok, %d capped (want 10/10)", ok, capped)
	}
}
