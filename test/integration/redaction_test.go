//go:build integration

package integration

import (
	"context"
	"strings"
	"testing"

	"github.com/NagaRameshKB/surya/internal/telemetry"
	"github.com/NagaRameshKB/surya/internal/tenancy"
	"github.com/NagaRameshKB/surya/internal/testpg"
)

// TestTracePhoneNumbersRedactedAtRest (issue #45): a decision trace whose summary, action and
// options carry phone numbers without separators is stored in PostgreSQL with every number
// redacted, while the run id (a UUID) and a Unix timestamp survive unchanged.
func TestTracePhoneNumbersRedactedAtRest(t *testing.T) {
	db := testpg.New(t)
	tid, envs := db.Seed(t, "acme", map[string]string{"dev": "dev"})
	ctx := tenancy.WithPrincipal(context.Background(), tenancy.Principal{
		Issuer: "https://idp", Subject: "agent:triage",
		TenantID: tid, EnvironmentID: envs["dev"], EnvKind: "dev",
	})
	const run = "2e33786a-76f5-4123-9876-543210fedcba"
	rec := &telemetry.Recorder{DB: db.App}
	if _, err := rec.Record(ctx, telemetry.Decision{
		RunID: run, Agent: "triage", Kind: telemetry.KindTool,
		Summary: "customer asked for a call back on 9876543210 at 1765432100 about run " + run,
		Action:  "notify +14155550134", Options: []string{"call 09876543210", "email"},
	}); err != nil {
		t.Fatal(err)
	}
	var summary, action, options string
	if err := db.Admin.QueryRow(context.Background(), `SELECT reasoning_summary, selected_action, considered_options::text
		FROM surya.trace_events WHERE run_id = $1`, run).Scan(&summary, &action, &options); err != nil {
		t.Fatal(err)
	}
	stored := summary + " | " + action + " | " + options
	for _, phone := range []string{"9876543210", "4155550134", "09876543210"} {
		if strings.Contains(stored, phone) {
			t.Errorf("phone number %s stored in a trace: %s", phone, stored)
		}
	}
	if strings.Count(stored, telemetry.RedPhone) != 3 || !strings.Contains(summary, run) || !strings.Contains(summary, "1765432100") {
		t.Fatalf("stored trace %q: want 3 phone placeholders, the run id and the timestamp intact", stored)
	}
}
