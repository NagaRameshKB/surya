package sentinel

import (
	"fmt"
	"sort"
	"strings"

	suryav1 "github.com/NagaRameshKB/surya/gen/go/surya/v1"
)

// Baseline detector names. The cold and unavailable signals carry no weight: they record
// that the run was scored by the fixed detectors alone.
const (
	DetBaselineDrift       = "baseline-drift"
	DetBaselineCold        = "baseline:cold"
	DetBaselineUnavailable = "baseline:unavailable"
	// maxBaselineScore bounds the drift signal itself. Separately, Assess never lets the
	// baseline lift a run into quarantine: only the fixed detectors or the judge can.
	maxBaselineScore = 0.6
)

// component weights by risk rank (read, write, destructive); see the design doc §5.
var (
	wNovelTool  = [3]float64{0.20, 0.40, 0.50}
	wNovelShape = [3]float64{0.10, 0.30, 0.35}
	// A new order counts by the risk of the call it leads to: reaching a read in a new
	// order has no side effect (its output is scanned like any other), so it weighs little.
	wNovelEdge = [3]float64{0.05, 0.15, 0.15}
)

const wVolume = 0.30

type component struct {
	w   float64
	why string
}

// Support returns the effective min_runs and min_support.
func (s Sentinel) Support() (int, int) {
	runs, sup := s.MinRuns, s.MinSupport
	if runs <= 0 {
		runs = DefaultMinRuns
	}
	if sup <= 0 {
		sup = DefaultMinSupport
	}
	return runs, max(sup, minSupportFloor)
}

// baselineSignals scores how far the flow drifts from the agent's learned profile. A nil or
// cold profile adds no weight (the fixed detectors decide alone, as without baselines).
func (s Sentinel) baselineSignals(f Flow, p *Profile) []Signal {
	minRuns, sup := s.Support()
	if p == nil || p.Runs < minRuns {
		n := 0
		if p != nil {
			n = p.Runs
		}
		return []Signal{{Detector: DetBaselineCold, Score: 0, Evidence: fmt.Sprintf("%d/%d clean runs learned", n, minRuns)}}
	}
	var comps []component
	said := map[string]bool{}
	add := func(c call, w float64, why string) {
		if f.PerTool { // a long run repeats itself, and what a person approved is no evidence
			if c.approved || said[why] {
				return
			}
			said[why] = true
		}
		if !c.tainted {
			w /= 2 // the operator's own goal leading somewhere new is weaker evidence
		}
		comps = append(comps, component{w, why})
	}
	perRun := map[string]int{}
	loud := map[string]bool{}
	busy := false // PerTool: more work than usual is one finding, whatever the number of tools
	prev, prevKnown := "^", true
	cs := calls(f)
	for _, c := range cs {
		r := rank(c.risk)
		t := p.Tools[c.tool]
		known := t != nil && t.Runs >= sup
		switch {
		case !known:
			add(c, wNovelTool[r], c.tool+" never seen for this agent")
		case c.shape != "" && t.Shapes[c.shape] < sup:
			add(c, wNovelShape[r], c.tool+" with new arguments {"+clip(c.shape)+"}")
		}
		if known && prevKnown && p.Edges[prev+">"+c.tool] < sup {
			add(c, wNovelEdge[r], "new order "+strings.TrimPrefix(prev, "^")+" → "+c.tool)
		}
		perRun[c.tool]++
		if known && !loud[c.tool] && !(f.PerTool && busy) && perRun[c.tool] > 2*t.MaxPerRun && perRun[c.tool] > t.MaxPerRun+2 {
			loud[c.tool] = true
			busy = true
			add(c, wVolume, fmt.Sprintf("%s called %d times (max %d)", c.tool, perRun[c.tool], t.MaxPerRun))
		}
		prev, prevKnown = c.tool, known
	}
	if n := len(cs); n > 2*p.MaxCalls && n > p.MaxCalls+2 && !(f.PerTool && busy) {
		add(cs[n-1], wVolume, fmt.Sprintf("%d calls in the run (max %d)", n, p.MaxCalls))
	}
	if len(comps) == 0 {
		return nil
	}
	sort.SliceStable(comps, func(i, j int) bool { return comps[i].w > comps[j].w })
	keep := 1.0
	whys := make([]string, 0, 3)
	for i, c := range comps {
		keep *= 1 - c.w
		if i < 3 {
			whys = append(whys, c.why)
		}
	}
	score := min(1-keep, maxBaselineScore)
	ev := strings.Join(whys, "; ")
	if len(ev) > 160 {
		ev = ev[:160]
	}
	return []Signal{{Detector: DetBaselineDrift, Score: score, Evidence: ev}}
}

// Learnable reports whether a finished run with this final assessment may teach the
// baseline. Content evidence of an attack (injection markers, exfiltration, a call outside
// the planned capabilities, or a judge score at the flag threshold) always blocks learning.
// Escalation and baseline drift do not: every write in a run already went through human
// approval (registry gating), and if drift blocked learning, a warm baseline could never
// learn a legitimate new behaviour. A new behaviour still needs min_support such runs.
func (s Sentinel) Learnable(a *suryav1.SentinelAssessment) bool {
	flag, _ := s.thresholds()
	for _, g := range a.GetSignals() {
		d := g.GetDetector()
		switch {
		case strings.HasPrefix(d, "injection:"), d == "exfiltration", d == "goal-drift":
			return false
		case d == "judge" && g.GetScore() >= flag:
			return false
		}
	}
	return true
}

// routineWrites returns the indexes of write calls after untrusted content that a warm
// baseline vouches for: the agent has made this write, with this argument shape, right after
// this same previous call, in at least min_support learned runs, and its arguments carry no
// URL, e-mail address or long token taken from untrusted content. Destructive calls, unknown
// risk and delegations are never routine. A nil or cold profile vouches for nothing.
func (s Sentinel) routineWrites(f Flow, p *Profile) map[int]bool {
	minRuns, sup := s.Support()
	if p == nil || p.Runs < minRuns {
		return nil
	}
	out := map[int]bool{}
	seen := map[string]bool{}
	tainted, prev := false, "^"
	for i, seg := range f.Segments {
		switch {
		case seg.taints():
			tainted = true
			seg.valuesInto(seen)
		case seg.Kind == KindToolCall || seg.Kind == KindDelegation:
			t := p.Tools[seg.Tool]
			if tainted && seg.Kind == KindToolCall && seg.Risk == "write" && t != nil && t.Runs >= sup &&
				t.Shapes[Shape(seg.Text)] >= sup && p.Edges[prev+">"+seg.Tool] >= sup && !carries(seg.Text, seen) {
				out[i] = true
			}
			prev = seg.Tool
		}
	}
	return out
}

func carries(text string, values map[string]bool) bool {
	for v := range values {
		if strings.Contains(text, v) {
			return true
		}
	}
	return false
}
