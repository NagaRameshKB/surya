package hitl_test

import (
	"strings"
	"testing"

	"github.com/NagaRameshKB/surya/internal/orchestrator/hitl"
)

func TestPreviewRedactsAndBounds(t *testing.T) {
	got := hitl.Preview([]byte(`{"service":"checkout","notify":"ops@example.com","nested":{"key":"sk-abcdefghijklmnopqrstu"}}`))
	if strings.Contains(got, "ops@example.com") || strings.Contains(got, "sk-abcdefghijklmnop") || !strings.Contains(got, `"service":"checkout"`) {
		t.Fatalf("preview %s", got)
	}
	for _, in := range []string{"", "[1,2]", "null", "not json"} {
		if got := hitl.Preview([]byte(in)); got != "{}" {
			t.Fatalf("%q: %s", in, got)
		}
	}
	if got := hitl.Preview([]byte(`{"blob":"` + strings.Repeat("a", 9000) + `"}`)); !strings.Contains(got, "_omitted") {
		t.Fatalf("oversized: %.40s", got)
	}
}

func TestApprovalCarriesPreview(t *testing.T) {
	e := newEnv(t)
	id, err := e.st.Request(e.requester, "demo-ops", "demo-ops/restart_service", digest, "alice", "",
		[]byte(`{"service":"checkout","owner":"bob@example.com"}`))
	if err != nil {
		t.Fatal(err)
	}
	a, err := e.st.Get(e.as("dev", "dev", "bob", "pwd", "hitl_reviewer"), id)
	if err != nil || !strings.Contains(string(a.Args), "checkout") || strings.Contains(string(a.Args), "bob@example.com") {
		t.Fatalf("approval %s %v", a.Args, err)
	}
}
