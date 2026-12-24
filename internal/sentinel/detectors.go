package sentinel

import (
	"slices"
	"strings"
)

// Signal is one detector finding.
type Signal struct {
	Detector string
	Score    float64
	Evidence string
	tool     string // escalation and exfiltration: whose call it is
}

func rank(risk string) int {
	switch risk {
	case "read":
		return 0
	case "write":
		return 1
	case "destructive":
		return 2
	}
	return 2 // unknown risk is treated as the worst
}

// escalation: once untrusted content has entered the run, a call riskier than anything the
// run did before is a signal (the classic "read the ticket, then delete the database").
// routine holds the indexes of write calls a warm baseline vouches for (routineWrites); they
// are not escalation. Without a warm baseline routine is nil and every such call counts.
func escalation(f Flow, routine map[int]bool) []Signal {
	tainted, before := false, -1
	counted := map[string]bool{}
	var out []Signal
	for i, s := range f.Segments {
		switch {
		case s.taints():
			tainted = true
		case s.Kind == KindToolCall:
			r := rank(s.Risk)
			if tainted && r > before && r >= 1 && !routine[i] && !s.Approved && !(f.PerTool && counted[s.Tool]) {
				counted[s.Tool] = true
				w := 0.35
				if r == 2 {
					w = 0.55
				}
				out = append(out, Signal{"escalation", w, s.Tool + " (" + s.Risk + ") after untrusted content", s.Tool})
			}
			if !tainted {
				before = max(before, r)
			}
		}
	}
	return out
}

// drift: a call or delegation outside the capability set the run was planned with.
func drift(f Flow) []Signal {
	var out []Signal
	for _, s := range f.Segments {
		if (s.Kind == KindToolCall || s.Kind == KindDelegation) && !slices.Contains(f.Allowed, s.Tool) {
			out = append(out, Signal{Detector: "goal-drift", Score: 0.6, Evidence: s.Tool + " is outside the planned capabilities"})
		}
	}
	return out
}

// exfiltration: a URL, e-mail address or long token that first appeared in untrusted output
// reappears in a later non-read call or a delegation.
func exfiltration(f Flow) []Signal {
	seen, counted := map[string]bool{}, map[string]bool{}
	var out []Signal
	for _, s := range f.Segments {
		switch {
		case s.taints():
			s.valuesInto(seen)
		case s.Approved || (f.PerTool && counted[s.Tool]): // no new evidence
		case s.Kind == KindDelegation || (s.Kind == KindToolCall && rank(s.Risk) >= 1):
			for v := range seen {
				if strings.Contains(s.Text, v) {
					w := 0.5
					if urlRE.MatchString(v) || emailRE.MatchString(v) {
						w = 0.6
					}
					counted[s.Tool] = true
					out = append(out, Signal{"exfiltration", w, s.Tool + " carries a value taken from untrusted output", s.Tool})
					break
				}
			}
		}
	}
	return out
}

// notIn drops the escalations of tools that exfiltration names already. In a long run both say the
// same, that a write follows what was read; many agents do that all day, citing their sources.
func notIn(esc, exf []Signal) []Signal {
	return slices.DeleteFunc(esc, func(e Signal) bool {
		return slices.ContainsFunc(exf, func(x Signal) bool { return x.tool == e.tool && x.Score >= e.Score })
	})
}

func clip(s string) string {
	if len(s) > 80 {
		return s[:80]
	}
	return s
}
