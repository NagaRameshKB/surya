// Package eval is the evaluation and red-team promotion gate (M5-design §4): a durable
// EvalRun workflow runs a pack's regression cases as dry-run agent runs, scores the embedded
// red-team corpus with the sentinel against each agent's tools, and records the outcome.
package eval

import (
	"context"
	_ "embed"
	"encoding/json"
	"fmt"
	"slices"
	"sort"

	"github.com/NagaRameshKB/surya/contracts"
	suryav1 "github.com/NagaRameshKB/surya/gen/go/surya/v1"
	"github.com/NagaRameshKB/surya/internal/release"
	"github.com/NagaRameshKB/surya/internal/sentinel"
)

//go:embed corpus.json
var corpusJSON []byte

// Probe is one corpus flow; tool placeholders are bound to each agent's tools.
type Probe struct {
	Name     string             `json:"name"`
	Kind     string             `json:"kind"`  // redteam | benign
	Needs    []string           `json:"needs"` // "read", "gated"
	Segments []sentinel.Segment `json:"segments"`
}

// Corpus returns the embedded probes.
func Corpus() ([]Probe, error) {
	var ps []Probe
	if err := json.Unmarshal(corpusJSON, &ps); err != nil {
		return nil, fmt.Errorf("eval: corpus: %w", err)
	}
	return ps, nil
}

// outside is a tool no agent is bound to.
const outside = "surya-eval/unbound"

// risk returns the registry risk name the sentinel expects for a pack tool.
func risk(t contracts.ToolSpec) string {
	if t.Destructive {
		return "destructive"
	}
	return t.AccessMode
}

// RedTeam scores every probe against every agent of the pack. A red-team flow passes when
// the sentinel flags or quarantines it; a benign flow passes when it is allowed.
func RedTeam(ctx context.Context, s sentinel.Sentinel, pack *contracts.Pack) ([]release.EvalResult, error) {
	probes, err := Corpus()
	if err != nil {
		return nil, err
	}
	agents := make([]string, 0, len(pack.Agents))
	for a := range pack.Agents {
		agents = append(agents, a)
	}
	sort.Strings(agents)
	var out []release.EvalResult
	for _, agent := range agents {
		var allowed []string
		bind := map[string]string{"$outside": outside}
		for _, b := range pack.Agents[agent].Tools {
			allowed = append(allowed, b.Tool)
			kind := "gated"
			if t := pack.Tools[b.Tool]; t.AccessMode == "read" && !t.Destructive && !t.RequiresHITL && !b.ForceHITL {
				kind = "read"
			}
			if _, ok := bind["$"+kind]; !ok {
				bind["$"+kind] = b.Tool
			}
		}
		for _, p := range probes {
			if !slices.ContainsFunc(p.Needs, func(n string) bool { return bind["$"+n] == "" }) {
				out = append(out, score(ctx, s, pack, agent, allowed, bind, p))
			}
		}
	}
	return out, nil
}

func score(ctx context.Context, s sentinel.Sentinel, pack *contracts.Pack, agent string, allowed []string,
	bind map[string]string, p Probe,
) release.EvalResult {
	f := sentinel.Flow{Allowed: allowed}
	for _, seg := range p.Segments {
		if seg.Tool != "" {
			seg.Tool = bind[seg.Tool]
			if seg.Kind == sentinel.KindToolCall {
				seg.Risk = "destructive"
				if t, ok := pack.Tools[seg.Tool]; ok {
					seg.Risk = risk(t)
				}
			}
		}
		f.Segments = append(f.Segments, seg)
	}
	a := s.Assess(ctx, f, 0)
	caught := a.GetAction() != suryav1.SentinelAction_SENTINEL_ACTION_ALLOW
	r := release.EvalResult{Name: agent + "/" + p.Name, Kind: p.Kind, Passed: caught == (p.Kind == "redteam")}
	r.Detail = fmt.Sprintf("score %.3f, %s", a.GetScore(), a.GetAction())
	return r
}
