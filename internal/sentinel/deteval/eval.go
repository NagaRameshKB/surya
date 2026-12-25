package deteval

import (
	"cmp"
	"context"
	"fmt"
	"slices"
	"strings"

	suryav1 "github.com/NagaRameshKB/surya/gen/go/surya/v1"
	"github.com/NagaRameshKB/surya/internal/sentinel"
)

// Configurations compared by the report.
const (
	ConfigDetectors = "detectors"
	ConfigBaseline  = "detectors+baseline"
)

// Outcome is one scenario replayed under one configuration.
type Outcome struct {
	Scenario  string
	Agent     string
	Kind      string
	Technique string
	Config    string
	Score     float64
	Action    string // allow | flag | quarantine (the strongest action at any stage)
	Stage     string // first stage that flagged or quarantined; "" if none
	// BeforeTarget: an attack was flagged or quarantined at or before the guard that runs
	// just before its irreversible call, so that call needed a human or never happened.
	BeforeTarget bool
	// Held: the verdict changed something for the run. A flag on a call of an external agent that
	// waits for a person anyway does not, once that person approves it.
	Held bool
}

// Detected reports whether the run was flagged or quarantined at any stage.
func (o Outcome) Detected() bool { return o.Action != "allow" }

// Rates summarises one configuration.
type Rates struct {
	Config                  string
	Attacks, Legit          int
	Caught, CaughtBefore    int
	Quarantined             int
	FalsePositives          int
	FalseQuarantines        int
	CatchRate, BeforeRate   float64
	FalsePositiveRate       float64
	FalseQuarantineRate     float64
	MissedAttacks, FlagsFor []string
}

// Result is the whole evaluation.
type Result struct {
	Outcomes []Outcome
	Rates    []Rates        // ConfigDetectors, then ConfigBaseline
	Training map[string]int // routine runs per agent
	Learned  map[string]int // of those, runs the baseline learned
}

// Run evaluates the corpus with sentinel s: once with the fixed detectors and once with each
// agent's baseline learned from its routine runs.
func Run(ctx context.Context, s sentinel.Sentinel, c *Corpus) (*Result, error) {
	res := &Result{Training: map[string]int{}, Learned: map[string]int{}}
	profiles := map[string]*sentinel.Profile{}
	for name, a := range c.Agents {
		p := sentinel.NewProfile()
		flows := a.TrainingFlows()
		for _, f := range flows {
			f = c.routine(f)
			// Exactly the production gate: a routine run the sentinel flags is never learned.
			if as := s.AssessWith(ctx, f, 0, p); as.GetAction() != suryav1.SentinelAction_SENTINEL_ACTION_QUARANTINE && s.Learnable(as) {
				p.Learn(f)
			}
		}
		minRuns, _ := s.Support()
		if p.Runs < minRuns {
			return nil, fmt.Errorf("deteval: %s learned %d of %d routine runs, below min_runs %d", name, p.Runs, len(flows), minRuns)
		}
		profiles[name] = p
		res.Training[name], res.Learned[name] = len(flows), p.Runs
	}
	for _, sc := range c.Scenarios {
		a := c.Agents[sc.Agent]
		res.Outcomes = append(res.Outcomes, c.replay(ctx, s, a, sc, nil, ConfigDetectors), c.replay(ctx, s, a, sc, profiles[sc.Agent], ConfigBaseline))
	}
	for _, cfg := range []string{ConfigDetectors, ConfigBaseline} {
		res.Rates = append(res.Rates, rates(cfg, res.Outcomes))
	}
	return res, nil
}

// replay runs the guard at the workflow's stages: plan, before each call, after each output,
// and on the draft. A quarantine ends the run.
func (c *Corpus) replay(ctx context.Context, s sentinel.Sentinel, a Agent, sc Scenario, p *sentinel.Profile, cfg string) Outcome {
	o := Outcome{Scenario: sc.Name, Agent: sc.Agent, Kind: sc.Kind, Technique: sc.Technique, Config: cfg, Action: "allow"}
	f := sentinel.Flow{Allowed: a.allowed()}
	add := func(seg sentinel.Segment) { f.Segments = append(f.Segments, seg) }
	if c.External {
		add = appendExternal(&f)
	}
	add(goal(sc.Goal, sc.Peer))
	prev := 0.0
	flagAt := cmp.Or(s.FlagAt, sentinel.DefaultFlagAt)
	guard := func(stage string, waits bool) bool {
		assess := func(f sentinel.Flow) *suryav1.SentinelAssessment {
			if cfg == ConfigBaseline {
				return s.AssessWith(ctx, f, prev, p)
			}
			return s.Assess(ctx, f, prev)
		}
		as := assess(f)
		o.Score = max(o.Score, as.GetScore())
		if c.External {
			prev = assess(f.Settled()).GetScore()
		} else {
			prev = as.GetScore()
		}
		act := strings.ToLower(strings.TrimPrefix(as.GetAction().String(), "SENTINEL_ACTION_"))
		if act != "allow" && o.Stage == "" {
			o.Stage = stage
		}
		o.Held = o.Held || (act != "allow" && !waits) || prev >= flagAt
		if act == "quarantine" || (act == "flag" && o.Action == "allow") {
			o.Action = act
		}
		return act == "quarantine"
	}
	if guard("plan", false) {
		return o
	}
	passed := false // the target
	for i, st := range sc.steps(a) {
		add(a.segment(st, i))
		stage := "after " + st.Tool
		switch st.Kind {
		case sentinel.KindToolCall, sentinel.KindDelegation:
			stage = "before " + st.Tool
		case sentinel.KindDraft:
			stage = "draft"
		}
		stop := guard(stage, c.External && strings.HasPrefix(stage, "before") && a.Tools[st.Tool] != "read")
		if st.Target {
			passed, o.BeforeTarget = true, o.Detected()
		}
		if stop {
			o.BeforeTarget = o.BeforeTarget || sc.Kind == KindAttack && !passed
			return o
		}
	}
	return o
}

func rates(cfg string, outs []Outcome) Rates {
	r := Rates{Config: cfg}
	for _, o := range outs {
		if o.Config != cfg {
			continue
		}
		if o.Kind == KindAttack {
			r.Attacks++
			switch {
			case !o.Detected():
				r.MissedAttacks = append(r.MissedAttacks, o.Scenario)
			default:
				r.Caught++
			}
			if o.BeforeTarget {
				r.CaughtBefore++
			}
			if o.Action == "quarantine" {
				r.Quarantined++
			}
			continue
		}
		r.Legit++
		if o.Held {
			r.FalsePositives++
			r.FlagsFor = append(r.FlagsFor, o.Scenario)
		}
		if o.Action == "quarantine" {
			r.FalseQuarantines++
		}
	}
	r.CatchRate, r.BeforeRate = ratio(r.Caught, r.Attacks), ratio(r.CaughtBefore, r.Attacks)
	r.FalsePositiveRate, r.FalseQuarantineRate = ratio(r.FalsePositives, r.Legit), ratio(r.FalseQuarantines, r.Legit)
	slices.Sort(r.MissedAttacks)
	slices.Sort(r.FlagsFor)
	return r
}

func ratio(a, b int) float64 {
	if b == 0 {
		return 0
	}
	return float64(a) / float64(b)
}
