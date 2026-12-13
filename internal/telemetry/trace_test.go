package telemetry_test

import (
	"context"
	"encoding/json"
	"io"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/jackc/pgx/v5"

	suryav1 "github.com/NagaRameshKB/surya/gen/go/surya/v1"
	"github.com/NagaRameshKB/surya/internal/registry/regtest"
	"github.com/NagaRameshKB/surya/internal/telemetry"
	"github.com/NagaRameshKB/surya/internal/tenancy"
	"github.com/NagaRameshKB/surya/internal/testpg"
)

func tenancyP() tenancy.Principal {
	return tenancy.Principal{TenantID: "t1", EnvironmentID: "e1", EnvKind: "dev", Subject: "agent:a"}
}

type sink struct {
	mu  sync.Mutex
	evs []*suryav1.TraceEvent
}

func (s *sink) Export(ev *suryav1.TraceEvent) { s.mu.Lock(); s.evs = append(s.evs, ev); s.mu.Unlock() }

const pii = "mail jane.doe@example.com card 4111 1111 1111 1111"

func TestRecordRedactsStoresAndScopes(t *testing.T) {
	db := testpg.New(t)
	tid, envs := db.Seed(t, "acme", map[string]string{"dev": "dev", "prod": "prod"})
	gid, genvs := db.Seed(t, "globex", map[string]string{"dev": "dev"})
	out := &sink{}
	var notified int
	r := &telemetry.Recorder{DB: db.App, Export: out, Notify: func(context.Context, *suryav1.TraceEvent) { notified++ }}
	ctx := regtest.Ctx(tid, envs["dev"], "dev", "agent:triage", "agent_runtime")
	ev, err := r.Record(ctx, telemetry.Decision{
		Kind: telemetry.KindPlan, RunID: "run-1", Agent: "triage", Summary: "user said " + pii,
		Options: []string{"demo-ops/read_metrics", pii}, Action: "call " + pii, Confidence: 7,
		Checks: []telemetry.Check{{Name: "prompt_signature", Passed: true, Detail: pii}},
		Trust:  suryav1.TrustLevel_TRUST_LEVEL_AUTHENTICATED_USER,
	})
	if err != nil {
		t.Fatal(err)
	}
	if ev.GetConfidence() != 1 || len(ev.GetTraceId()) != 32 || len(ev.GetSpanId()) != 16 || notified != 1 || len(out.evs) != 1 {
		t.Fatalf("event %+v notified %d exported %d", ev, notified, len(out.evs))
	}
	var stored string
	if err := db.Admin.QueryRow(context.Background(), `SELECT row_to_json(e)::text FROM surya.trace_events e`).Scan(&stored); err != nil {
		t.Fatal(err)
	}
	for _, leak := range []string{"jane.doe@example.com", "4111 1111 1111 1111", "4111111111111111"} {
		if strings.Contains(stored, leak) {
			t.Fatalf("stored trace leaks %q: %s", leak, stored)
		}
		raw, _ := json.Marshal(telemetry.Spans("surya", out.evs))
		if strings.Contains(string(raw), leak) {
			t.Fatalf("exported span leaks %q", leak)
		}
	}
	// Same run id in another environment or tenant sees nothing.
	for _, c := range []context.Context{
		regtest.Ctx(tid, envs["prod"], "prod", "agent:triage", "agent_runtime"),
		regtest.Ctx(gid, genvs["dev"], "dev", "agent:triage", "agent_runtime"),
	} {
		var n int
		err := tenancy.WithTx(c, db.App, func(tx pgx.Tx) error {
			return tx.QueryRow(c, `SELECT count(*) FROM surya.trace_events`).Scan(&n)
		})
		if err != nil || n != 0 {
			t.Fatalf("other scope sees %d traces (%v)", n, err)
		}
	}
	for _, d := range []telemetry.Decision{
		{Kind: "musing", RunID: "r", Agent: "a"}, {Kind: telemetry.KindPlan, Agent: "a"}, {Kind: telemetry.KindPlan, RunID: "r"},
	} {
		if _, err := r.Record(ctx, d); err == nil {
			t.Errorf("invalid decision %+v stored", d)
		}
	}
	if _, err := r.Record(context.Background(), telemetry.Decision{Kind: telemetry.KindPlan, RunID: "r", Agent: "a"}); err == nil {
		t.Error("decision without a principal stored")
	}
	if r.Stored() != 1 {
		t.Fatalf("stored %d", r.Stored())
	}
}

func TestBuildBoundsEverything(t *testing.T) {
	ev := telemetry.Build(tenancyP(), telemetry.Decision{
		Kind: telemetry.KindTool, RunID: "r", Agent: "a", Summary: strings.Repeat("x", 9000),
		Options: make([]string, 40), Checks: make([]telemetry.Check, 40), Confidence: -3,
	}, time.Now())
	if len([]rune(ev.GetReasoningSummary())) != telemetry.MaxSummaryRunes || len(ev.GetConsideredOptions()) != telemetry.MaxOptions ||
		len(ev.GetPolicyChecks()) != telemetry.MaxChecks || ev.GetConfidence() != 0 {
		t.Fatalf("not bounded: %d %d %d %v", len([]rune(ev.GetReasoningSummary())), len(ev.GetConsideredOptions()),
			len(ev.GetPolicyChecks()), ev.GetConfidence())
	}
	if id := telemetry.TraceID("t", "e", "r"); len(id) != 32 || id != telemetry.TraceID("t", "e", "r"+"") || id == telemetry.TraceID("t", "e2", "r") {
		t.Fatal("trace id must be stable per run and differ across environments")
	}
}

func TestOTLPExportAndDrop(t *testing.T) {
	var mu sync.Mutex
	var bodies []string
	status := http.StatusOK
	col := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		b, _ := io.ReadAll(r.Body)
		mu.Lock()
		defer mu.Unlock()
		if r.URL.Path != "/v1/traces" || r.Header.Get("Content-Type") != "application/json" {
			t.Errorf("bad request %s %s", r.URL.Path, r.Header.Get("Content-Type"))
		}
		bodies = append(bodies, string(b))
		w.WriteHeader(status)
	}))
	defer col.Close()
	o := telemetry.NewOTLP(col.URL, "surya-agentgw", nil, 2)
	o.Every = 10 * time.Millisecond
	ev := telemetry.Build(tenancyP(), telemetry.Decision{Kind: telemetry.KindGuard, RunID: "r", Agent: "triage", Action: "allow"}, time.Now())
	for range 3 {
		o.Export(ev) // queue of 2: the third is dropped, the run is not blocked
	}
	ctx, cancel := context.WithCancel(context.Background())
	done := make(chan struct{})
	go func() { o.Run(ctx); close(done) }()
	deadline := time.Now().Add(2 * time.Second)
	for s, _ := o.Counts(); s < 2 && time.Now().Before(deadline); s, _ = o.Counts() {
		time.Sleep(5 * time.Millisecond)
	}
	mu.Lock()
	status = http.StatusServiceUnavailable
	mu.Unlock()
	o.Export(ev)
	cancel()
	<-done
	sent, dropped := o.Counts()
	if sent != 2 || dropped != 2 {
		t.Fatalf("sent %d dropped %d", sent, dropped)
	}
	mu.Lock()
	defer mu.Unlock()
	if !strings.Contains(bodies[0], `"gen_ai.agent.name"`) || !strings.Contains(bodies[0], `"surya.decision_kind"`) ||
		!strings.Contains(bodies[0], ev.GetTraceId()) {
		t.Fatalf("span body %s", bodies[0])
	}
}
