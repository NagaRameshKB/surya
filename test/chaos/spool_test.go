//go:build chaos

package chaos

import (
	"context"
	"strings"
	"testing"

	"github.com/NagaRameshKB/surya/internal/audit"
)

// A halt issued while PostgreSQL is down, by an agentgw that then dies before the database
// returns, still reaches the ledger exactly once: the event waits in the durable JetStream
// spool and another replica drains it (docs/design/horizontal-scale.md, gap 4).
func TestHaltAuditSurvivesReplicaLoss(t *testing.T) {
	tg := start(t)
	run := "7f3c2a10-0000-4000-8000-0000000000a4"
	tg.pg.cut()
	r := tg.send("POST", "/v1/halts/runs/"+run, tg.tok("alice", "operator"), `{"reason":"pg down"}`, nil)
	if r.status >= 300 || !strings.Contains(r.body, `"audit_pending":true`) {
		t.Fatalf("halt with the database down: %d %s", r.status, r.body)
	}
	tg.built.Halts.Close() // the replica that issued the halt is gone
	tg.pg.restore()
	other := tg.gw()
	defer other.Halts.Close()
	count := func() (n int) {
		if err := tg.db.Admin.QueryRow(context.Background(), `SELECT count(*) FROM surya.audit_records
			WHERE event_type = 'killswitch.halt' AND payload::jsonb ->> 'run_id' = $1`, run).Scan(&n); err != nil {
			t.Fatal(err)
		}
		return n
	}
	waitFor(t, "halt audit record after the database returns", func() bool { return count() >= 1 })
	if n := count(); n != 1 {
		t.Fatalf("%d records for one halt", n)
	}
	if _, n, err := audit.VerifyDB(context.Background(), tg.db.Auditor, tg.tid, nil); err != nil || n == 0 {
		t.Fatalf("audit chain: %d records, %v", n, err)
	}
}
