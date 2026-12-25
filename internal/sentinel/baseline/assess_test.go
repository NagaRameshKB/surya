package baseline

import (
	"context"
	"errors"
	"strings"
	"testing"

	"github.com/NagaRameshKB/surya/internal/sentinel"
)

type fake struct {
	p        *sentinel.Profile
	err      error
	repeated bool
}

func (f fake) Load(context.Context, string) (*sentinel.Profile, error) { return f.p, f.err }

func (f fake) Learn(context.Context, string, string, sentinel.Flow) (bool, error) {
	return !f.repeated, f.err
}

func flowOf(tool string) sentinel.Flow {
	return sentinel.Flow{Allowed: []string{tool}, Segments: []sentinel.Segment{{Kind: sentinel.KindToolCall, Tool: tool, Risk: "read", Text: "{}"}}}
}

func TestAssessSaysHowTheBaselineTookPart(t *testing.T) {
	warm := sentinel.NewProfile()
	for range 5 {
		warm.Learn(flowOf("a/known"))
	}
	s := sentinel.Sentinel{MinRuns: 5, MinSupport: 2}
	for name, c := range map[string]struct {
		b      Baselines
		tool   string
		passed bool
		detail string
	}{
		"never ran":   {fake{}, "a/known", true, "cold (0/5"},
		"few runs":    {fake{p: &sentinel.Profile{Runs: 3}}, "a/known", true, "cold (3/5"},
		"as usual":    {fake{p: warm}, "a/known", true, "warm (5 clean runs); no drift"},
		"unusual":     {fake{p: warm}, "a/new", false, "drift"},
		"unavailable": {fake{err: errors.New("db down")}, "a/known", false, "unavailable"},
	} {
		_, checks := Assess(context.Background(), c.b, s, "w", flowOf(c.tool), 0)
		if len(checks) != 1 || checks[0].Passed != c.passed || !strings.Contains(checks[0].Detail, c.detail) {
			t.Errorf("%s: %+v", name, checks)
		}
	}
	if as, checks := Assess(context.Background(), nil, s, "w", flowOf("a/new"), 0.4); checks != nil || as.GetScore() != 0.4 {
		t.Errorf("without baselines: %+v %+v", as, checks)
	}
}

func TestLearnRunReports(t *testing.T) {
	for want, b := range map[string]Baselines{
		"clean run learned": fake{}, "already learned": fake{repeated: true}, "not learned: db down": fake{err: errors.New("db down")},
	} {
		if c := LearnRun(context.Background(), b, "w", "r", flowOf("a")); c.Detail != want || c.Passed != !strings.HasPrefix(want, "not") {
			t.Errorf("%+v, want %q", c, want)
		}
	}
}
