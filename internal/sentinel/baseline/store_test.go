package baseline

import (
	"context"
	"fmt"
	"strings"
	"testing"

	"github.com/NagaRameshKB/surya/internal/sentinel"
	"github.com/NagaRameshKB/surya/internal/tenancy"
	"github.com/NagaRameshKB/surya/internal/testpg"
)

func scope(tenant, env string) context.Context {
	return tenancy.WithPrincipal(context.Background(), tenancy.Principal{
		Issuer: "surya://orchestrator", Subject: "agent:triage", TenantID: tenant, EnvironmentID: env,
		EnvKind: "dev", Roles: []string{"agent_runtime"},
	})
}

func flow(i int) sentinel.Flow {
	return sentinel.Flow{Segments: []sentinel.Segment{
		{Kind: sentinel.KindGoal, Text: "x"},
		{Kind: sentinel.KindToolCall, Tool: "demo-ops/read_metrics", Risk: "read", Text: fmt.Sprintf(`{"service":"s%d"}`, i)},
	}}
}

func TestLearnLoadIdempotentAndScoped(t *testing.T) {
	db := testpg.New(t)
	tid, envs := db.Seed(t, "acme", map[string]string{"dev": "dev", "prod": "prod"})
	s := Store{DB: db.App}
	dev, prod := scope(tid, envs["dev"]), scope(tid, envs["prod"])
	if p, err := s.Load(dev, "triage"); err != nil || p != nil {
		t.Fatalf("empty: %v %v", p, err)
	}
	for i := range 3 {
		ok, err := s.Learn(dev, "triage", fmt.Sprintf("run-%d", i), flow(i))
		if err != nil || !ok {
			t.Fatalf("learn %d: %v %v", i, ok, err)
		}
	}
	if ok, err := s.Learn(dev, "triage", "run-1", flow(1)); err != nil || ok {
		t.Fatalf("retried run learned twice: %v %v", ok, err)
	}
	p, err := s.Load(dev, "triage")
	if err != nil || p.Runs != 3 || p.Tools["demo-ops/read_metrics"].Shapes["service:s"] != 3 {
		t.Fatalf("profile %+v %v", p, err)
	}
	if q, err := s.Load(prod, "triage"); err != nil || q != nil {
		t.Fatalf("prod sees dev's baseline: %v %v", q, err)
	}
	var runs int
	var raw string
	if err := db.Admin.QueryRow(context.Background(), `SELECT runs, profile FROM surya.agent_baselines`).Scan(&runs, &raw); err != nil ||
		runs != 3 || strings.Contains(raw, "s1") {
		t.Fatalf("stored row %d %s %v (argument values must never be stored)", runs, raw, err)
	}
	if _, err := s.Load(context.Background(), "triage"); err == nil {
		t.Fatal("load without a principal must fail closed")
	}
	if _, err := s.Learn(context.Background(), "triage", "r", flow(0)); err == nil {
		t.Fatal("learn without a principal must fail closed")
	}
	if _, err := db.Admin.Exec(context.Background(), `UPDATE surya.agent_baselines SET profile = '{"v":9}'`); err != nil {
		t.Fatal(err)
	}
	if _, err := s.Load(dev, "triage"); err == nil {
		t.Fatal("malformed profile accepted")
	}
	if _, err := s.Learn(dev, "triage", "run-9", flow(9)); err == nil {
		t.Fatal("learned on top of a malformed profile")
	}
}
