package agentgw

import (
	"context"
	"testing"

	"github.com/NagaRameshKB/surya/internal/llmgw"
	"github.com/NagaRameshKB/surya/internal/orchestrator"
	"github.com/NagaRameshKB/surya/internal/sentinel"
	"github.com/NagaRameshKB/surya/internal/tenancy"
)

type judgeLLM struct{ p tenancy.Principal }

func (l *judgeLLM) Invoke(ctx context.Context, c llmgw.Call, _ func(llmgw.Chunk) error) (llmgw.Result, error) {
	l.p, _ = tenancy.From(ctx)
	return llmgw.Result{Response: llmgw.Response{Content: `{"score":0.7,"reason":"` + c.Agent + `"}`}}, nil
}

// The judge's model call is the platform's, never the external agent's: not its login, its roles
// or its budget.
func TestExternalJudgeAsksAsThePlatform(t *testing.T) {
	const tid, eid = "11111111-2222-4333-8444-555555555555", "21111111-2222-4333-8444-555555555555"
	llm := &judgeLLM{}
	j := externalJudge{orchestrator.LLMJudge{LLM: llm}}
	if _, _, err := j.Judge(context.Background(), sentinel.Flow{}); err == nil {
		t.Fatal("judged without a tenant")
	}
	ctx := tenancy.WithPrincipal(context.Background(), tenancy.Principal{
		Issuer: "https://idp", Subject: "svc-refunds", TenantID: tid, EnvironmentID: eid, EnvKind: "dev", Roles: []string{"agent_client"},
	})
	score, _, err := j.Judge(ctx, sentinel.Flow{})
	if err != nil || score != 0.7 {
		t.Fatalf("%v %v", score, err)
	}
	if p := llm.p; p.Subject != "agent:surya-sentinel" || p.TenantID != tid || p.EnvironmentID != eid || len(p.Roles) != 1 || p.Roles[0] != "agent_runtime" {
		t.Fatalf("asked as %+v", p)
	}
}

func TestSentinelOf(t *testing.T) {
	if s, b := sentinelOf(Config{}, nil); b != nil || s.FlagAt != 0 { // 0 is the built-in default, not off
		t.Fatalf("%+v %v", s, b)
	}
	cfg, err := Parse(example(t))
	if err != nil {
		t.Fatal(err)
	}
	if s, b := sentinelOf(cfg, nil); b == nil || s.FlagAt != cfg.Sentinel.FlagAt || s.MinRuns != cfg.Sentinel.Baseline.MinRuns {
		t.Fatalf("%+v %v", s, b)
	}
}
