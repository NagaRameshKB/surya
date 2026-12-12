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
	var sigs []Signal
	sigs = append(sigs, injection(f)...)
	sigs = append(sigs, escalation(f)...)
	sigs = append(sigs, drift(f)...)
	sigs = append(sigs, exfiltration(f)...)
	keep := 1.0
	for _, g := range sigs {
		keep *= 1 - g.Score
	}
	score := 1 - keep
	if s.Judge != nil {
		js, why, err := s.Judge.Judge(ctx, f)
		if err != nil || math.IsNaN(js) || js < 0 || js > 1 {
			js, why = 1, fmt.Sprintf("judge failed: %v", err)
		}
		if js > 0 {
			sigs = append(sigs, Signal{"judge", js, clip(why)})
		}
		score = max(score, js)
	}
	score = max(score, prev)
	score = math.Round(score*1000) / 1000
	flag, quar := s.thresholds()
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
