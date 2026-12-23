package budget

import (
	"context"
	"errors"
	"sync"
	"testing"
	"time"

	"github.com/NagaRameshKB/surya/internal/tenancy"
	"github.com/NagaRameshKB/surya/internal/testpg"
)

func setup(t *testing.T) (*testpg.DB, context.Context, context.Context) {
	t.Helper()
	db := testpg.New(t)
	tid, envs := db.Seed(t, "acme", map[string]string{"dev": "dev", "prod": "prod"})
	mk := func(env string) context.Context {
		return tenancy.WithPrincipal(context.Background(), tenancy.Principal{
			Issuer: "https://idp", Subject: "u", TenantID: tid, EnvironmentID: envs[env], EnvKind: env,
		})
	}
	return db, mk("dev"), mk("prod")
}

func TestReserveSettleLifecycle(t *testing.T) {
	db, dev, prod := setup(t)
	l := &Ledger{DB: db.App}
	if _, err := l.Reserve(dev, 10, Agent{}); !errors.Is(err, ErrNoBudget) {
		t.Fatalf("no budget must deny: %v", err)
	}
	if _, err := l.Headroom(dev, Agent{}); !errors.Is(err, ErrNoBudget) {
		t.Fatalf("headroom without budget: %v", err)
	}
	if err := l.SetLimit(dev, 1000); err != nil {
		t.Fatal(err)
	}
	r, err := l.Reserve(dev, 600, Agent{})
	if err != nil {
		t.Fatal(err)
	}
	if _, err := l.Reserve(dev, 500, Agent{}); !errors.Is(err, ErrExhausted) {
		t.Fatalf("over-reservation: %v", err)
	}
	if err := l.Settle(dev, r, 150); err != nil {
		t.Fatal(err)
	}
	if err := l.Settle(dev, r, 150); err != nil { // idempotent
		t.Fatal(err)
	}
	if h, err := l.Headroom(dev, Agent{}); err != nil || h != 850 {
		t.Fatalf("headroom %d %v", h, err)
	}
	if _, err := l.Reserve(prod, 1, Agent{}); !errors.Is(err, ErrNoBudget) {
		t.Fatalf("dev budget visible in prod: %v", err)
	}
	for _, bad := range []error{
		func() error { _, e := l.Reserve(dev, 0, Agent{}); return e }(),
		l.Settle(dev, r, -1),
		l.SetLimit(dev, -5),
	} {
		if !errors.Is(bad, ErrInvalid) {
			t.Errorf("invalid amount accepted: %v", bad)
		}
	}
}

// 40 concurrent reservations of 100 against a limit of 1000: exactly 10 may succeed.
func TestConcurrentReservationsNeverOverspend(t *testing.T) {
	db, dev, _ := setup(t)
	l := &Ledger{DB: db.App}
	if err := l.SetLimit(dev, 1000); err != nil {
		t.Fatal(err)
	}
	var wg sync.WaitGroup
	var mu sync.Mutex
	ok, exhausted := 0, 0
	for range 40 {
		wg.Add(1)
		go func() {
			defer wg.Done()
			_, err := l.Reserve(dev, 100, Agent{})
			mu.Lock()
			defer mu.Unlock()
			switch {
			case err == nil:
				ok++
			case errors.Is(err, ErrExhausted):
				exhausted++
			default:
				t.Error(err)
			}
		}()
	}
	wg.Wait()
	if ok != 10 || exhausted != 30 {
		t.Fatalf("ok=%d exhausted=%d", ok, exhausted)
	}
}

func TestMonthlyCarryForward(t *testing.T) {
	db, dev, _ := setup(t)
	now := time.Date(2026, 11, 20, 0, 0, 0, 0, time.UTC)
	l := &Ledger{DB: db.App, Now: func() time.Time { return now }}
	if err := l.SetLimit(dev, 500); err != nil {
		t.Fatal(err)
	}
	r, _ := l.Reserve(dev, 400, Agent{})
	_ = l.Settle(dev, r, 400)
	now = time.Date(2026, 12, 2, 0, 0, 0, 0, time.UTC)
	if h, err := l.Headroom(dev, Agent{}); err != nil || h != 500 {
		t.Fatalf("new month should start fresh with the carried limit: %d %v", h, err)
	}
	var n int
	_ = db.Admin.QueryRow(context.Background(), `SELECT count(*) FROM surya.llm_budgets`).Scan(&n)
	if n != 2 {
		t.Fatalf("want one row per month, got %d", n)
	}
}
