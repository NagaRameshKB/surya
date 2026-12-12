package quarantine

import (
	"context"
	"errors"
	"strings"
	"testing"

	"github.com/NagaRameshKB/surya/internal/llmgw"
)

type fakeLLM struct {
	reply string
	err   error
	got   llmgw.Call
}

func (f *fakeLLM) Invoke(_ context.Context, c llmgw.Call, _ func(llmgw.Chunk) error) (llmgw.Result, error) {
	f.got = c
	return llmgw.Result{Response: llmgw.Response{Content: f.reply}}, f.err
}

func TestExtractIsQuarantinedAndBounded(t *testing.T) {
	f := &fakeLLM{reply: "```json\n{\"summary\":\"disk\\nfull\",\"facts\":[\"db-2 at 98%\u200b\"]}\n```"}
	ex, err := Extractor{LLM: f}.Extract(context.Background(), "ops/read", strings.Repeat("é", MaxInputBytes))
	if err != nil {
		t.Fatal(err)
	}
	if !f.got.Quarantined || !f.got.Tainted || f.got.Agent != Agent {
		t.Fatalf("extractor call not quarantined: %+v", f.got)
	}
	if tool := f.got.Messages[1]; tool.Role != llmgw.RoleTool || len(tool.Content) > MaxInputBytes {
		t.Fatalf("untrusted text must be a bounded tool turn (%s, %d bytes)", tool.Role, len(tool.Content))
	}
	if ex.Summary != "disk full" || ex.Facts[0] != "db-2 at 98%" {
		t.Fatalf("extract not cleaned: %+v", ex)
	}
	r := ex.Render("ops/read")
	if !strings.HasPrefix(r, "[untrusted data extracted from ops/read") || strings.Count(r, "\n") != 3 {
		t.Fatalf("render = %q", r)
	}
	if !strings.Contains(Withheld("ops/read"), "withheld") {
		t.Fatal("withheld text")
	}
}

func TestParseRejects(t *testing.T) {
	long := strings.Repeat("x", MaxSummaryRunes+1)
	facts := `["` + strings.Repeat(`a","`, MaxFacts) + `a"]`
	for _, bad := range []string{
		``, `not json`, `{"facts":[]}`, `{"summary":"x","tool":"ops/delete"}`, `{"summary":"x"} {"summary":"y"}`,
		`{"summary":"` + long + `"}`, `{"summary":"x","facts":` + facts + `}`,
		`{"summary":"x","facts":["` + strings.Repeat("y", MaxFactRunes+1) + `"]}`,
	} {
		if _, err := Parse(bad); !errors.Is(err, ErrMalformed) {
			t.Errorf("accepted %.60q", bad)
		}
	}
	f := &fakeLLM{err: llmgw.ErrForbidden}
	if _, err := (Extractor{LLM: f}).Extract(context.Background(), "t", "x"); !errors.Is(err, llmgw.ErrForbidden) {
		t.Fatalf("llm error lost: %v", err)
	}
}
