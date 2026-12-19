package audit_test

import (
	"context"
	"errors"
	"sync"
	"testing"

	"github.com/NagaRameshKB/surya/internal/audit"
	"github.com/NagaRameshKB/surya/internal/tenancy"
	"github.com/NagaRameshKB/surya/internal/testpg"
)

// RecordOnce appends an event id once per type, even from concurrent callers (two replicas
// draining the same spooled halt), and the chain still verifies.
func TestRecordOnce(t *testing.T) {
	db := testpg.New(t)
	tid, envs := db.Seed(t, "acme", map[string]string{"dev": "dev"})
	ctx := tenancy.WithPrincipal(context.Background(), tenancy.Principal{
		Issuer: "https://idp", Subject: "alice", TenantID: tid, EnvironmentID: envs["dev"], EnvKind: "dev",
	})
	rec := audit.Recorder{DB: db.App}
	id := "7c9e6679-7425-40de-944b-e07fc1f90ae7"
	ev := func(typ string) audit.Event {
		return audit.Event{Type: typ, Payload: map[string]any{audit.EventIDKey: id, "reason": "call 0123456789"}}
	}
	var wg sync.WaitGroup
	errs := make(chan error, 8)
	for range 8 {
		wg.Add(1)
		go func() { defer wg.Done(); errs <- rec.RecordOnce(ctx, ev("killswitch.halt")) }()
	}
	wg.Wait()
	close(errs)
	for err := range errs {
		if err != nil {
			t.Fatal(err)
		}
	}
	if err := rec.RecordOnce(ctx, ev("killswitch.lift")); err != nil {
		t.Fatal(err)
	}
	count := func(typ string) (n int) {
		if err := db.Admin.QueryRow(context.Background(), `SELECT count(*) FROM surya.audit_records
			WHERE event_type = $1 AND payload::jsonb ->> 'event_id' = $2`, typ, id).Scan(&n); err != nil {
			t.Fatal(err)
		}
		return n
	}
	if count("killswitch.halt") != 1 || count("killswitch.lift") != 1 {
		t.Fatalf("halt %d, lift %d: want one each", count("killswitch.halt"), count("killswitch.lift"))
	}
	if _, n, err := audit.VerifyDB(ctx, db.Admin, tid, nil); err != nil || n != 2 {
		t.Fatalf("chain: %d records, %v", n, err)
	}
	if err := rec.RecordOnce(ctx, audit.Event{Type: "killswitch.halt"}); !errors.Is(err, audit.ErrInvalidEvent) {
		t.Fatalf("event without an id accepted: %v", err)
	}
	if err := rec.RecordOnce(context.Background(), ev("killswitch.halt")); err == nil {
		t.Fatal("no principal accepted")
	}
}
