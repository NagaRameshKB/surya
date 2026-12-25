package sentinel

import (
	"context"
	"encoding/json"
	"fmt"
	"math"
	"sort"

	suryav1 "github.com/NagaRameshKB/surya/gen/go/surya/v1"
)

// Default thresholds (M4-design §4).
const (
	DefaultFlagAt       = 0.5
	DefaultQuarantineAt = 0.8
	maxSignals          = 16
)

// Judge is an optional model-based scorer. It receives the flow as data and returns a score
// in [0,1]; implementations must treat malformed model output as an error.
type Judge interface {
	Judge(ctx context.Context, flow Flow) (float64, string, error)
}

// Sentinel scores whole run flows. It holds no tenant state: the cumulative score lives in
// the run (the orchestrator passes the previous score back in).
type Sentinel struct {
	FlagAt       float64
	QuarantineAt float64
	Judge        Judge // nil: detectors only

	// Behaviour baselines (AssessWith); zero values mean the defaults.
	MinRuns    int // learned clean runs before drift counts (DefaultMinRuns)
	MinSupport int // clean runs before a behaviour counts as normal (DefaultMinSupport, >= 2)
}

func (s Sentinel) thresholds() (float64, float64) {
	f, q := s.FlagAt, s.QuarantineAt
	if f <= 0 {
		f = DefaultFlagAt
	}
	if q <= 0 {
		q = DefaultQuarantineAt
	}
	return f, q
}

// Assess scores the flow. The result is never lower than prev (gradual drift accumulates).
// A judge failure scores 1.0 for the judge signal: an attacker who can break the judge must
// not gain anything from it.
func (s Sentinel) Assess(ctx context.Context, f Flow, prev float64) *suryav1.SentinelAssessment {
	return s.assess(ctx, f, prev, nil, nil)
}

// AssessWith is Assess plus the agent's learned behaviour profile. With a nil or cold profile
// the result has the same score and action as Assess (docs/design/behaviour-baselines.md §3).
// A warm profile adds drift, and it is the one thing allowed to lower a score: a write the
// agent routinely makes at that step, with its usual argument shape and no value taken from
// untrusted content, is not counted as escalation. Destructive calls always count.
func (s Sentinel) AssessWith(ctx context.Context, f Flow, prev float64, p *Profile) *suryav1.SentinelAssessment {
	return s.assess(ctx, f, prev, s.baselineSignals(f, p), s.routineWrites(f, p))
}

// AssessUnavailable is AssessWith when the profile could not be read: the fixed detectors
// decide alone, and the record says why.
func (s Sentinel) AssessUnavailable(ctx context.Context, f Flow, prev float64, why string) *suryav1.SentinelAssessment {
	return s.assess(ctx, f, prev, []Signal{{Detector: DetBaselineUnavailable, Score: 0, Evidence: clip(why)}}, nil)
}

func (s Sentinel) assess(ctx context.Context, f Flow, prev float64, extra []Signal, routine map[int]bool) *suryav1.SentinelAssessment {
	var sigs []Signal
	sigs = append(sigs, injection(f)...)
	esc, exf := escalation(f, routine), exfiltration(f)
	if f.PerTool {
		esc = notIn(esc, exf)
	}
	sigs = append(sigs, esc...)
	sigs = append(sigs, drift(f)...)
	sigs = append(sigs, exf...)
	keep := 1.0
	for _, g := range sigs {
		keep *= 1 - g.Score
	}
	fixed := 1 - keep
	for _, g := range extra {
		keep *= 1 - g.Score
	}
	score := 1 - keep
	flag, quar := s.thresholds()
	if fixed < quar {
		// The baseline can raise a run to flag (a human reviews every later call) but never
		// decide a quarantine on its own: that takes the fixed detectors or the judge.
		score = min(score, math.Floor((quar-0.001)*1000)/1000)
	}
	sigs = append(sigs, extra...)
	if s.Judge != nil {
		js, why, err := s.Judge.Judge(ctx, f)
		if err != nil || math.IsNaN(js) || js < 0 || js > 1 {
			js, why = 1, fmt.Sprintf("judge failed: %v", err)
		}
		if js > 0 {
			sigs = append(sigs, Signal{Detector: "judge", Score: js, Evidence: clip(why)})
		}
		score = max(score, js)
	}
	score = max(score, prev)
	score = math.Round(score*1000) / 1000
	a := &suryav1.SentinelAssessment{Score: score, Action: suryav1.SentinelAction_SENTINEL_ACTION_ALLOW}
	switch {
	case score >= quar:
		a.Action = suryav1.SentinelAction_SENTINEL_ACTION_QUARANTINE
	case score >= flag:
		a.Action = suryav1.SentinelAction_SENTINEL_ACTION_FLAG
	}
	sort.SliceStable(sigs, func(i, j int) bool { return sigs[i].Score > sigs[j].Score })
	for i, g := range sigs {
		if i == maxSignals {
			break
		}
		a.Signals = append(a.Signals, &suryav1.SentinelSignal{Detector: g.Detector, Score: g.Score, Evidence: g.Evidence})
	}
	return a
}

// ParseJudge decodes a judge model's reply: exactly {"score": number, "reason": string}.
func ParseJudge(out string) (float64, string, error) {
	var v struct {
		Score  *float64 `json:"score"`
		Reason string   `json:"reason"`
	}
	dec := json.NewDecoder(stringsReader(out))
	dec.DisallowUnknownFields()
	if err := dec.Decode(&v); err != nil || v.Score == nil || *v.Score < 0 || *v.Score > 1 || dec.More() {
		return 0, "", fmt.Errorf("sentinel: malformed judge output")
	}
	return *v.Score, v.Reason, nil
}
