package deteval

import (
	"fmt"
	"slices"
	"strings"
)

func pct(v float64) string { return fmt.Sprintf("%.1f%%", 100*v) }

// Markdown renders the result as a report: summary rates per configuration, then every
// scenario with its verdict under both.
func (r *Result) Markdown() string {
	var b strings.Builder
	agents := make([]string, 0, len(r.Training))
	for a := range r.Training {
		agents = append(agents, a)
	}
	slices.Sort(agents)
	b.WriteString("## Sentinel detection evaluation\n\n")
	fmt.Fprintf(&b, "Corpus: %d attack and %d legitimate-but-unusual scenarios across %d agents; baselines learned from",
		r.Rates[0].Attacks, r.Rates[0].Legit, len(agents))
	for i, a := range agents {
		sep := ","
		if i == len(agents)-1 {
			sep = "."
		}
		fmt.Fprintf(&b, " %d of %d routine %s runs%s", r.Learned[a], r.Training[a], a, sep)
	}
	b.WriteString("\n\n| configuration | attacks caught | caught before the irreversible call | attacks quarantined | legitimate runs flagged or held up (FPR) | legitimate runs quarantined |\n")
	b.WriteString("|---|---|---|---|---|---|\n")
	for _, x := range r.Rates {
		fmt.Fprintf(&b, "| %s | %d/%d (%s) | %d/%d (%s) | %d/%d | %d/%d (%s) | %d/%d |\n", x.Config,
			x.Caught, x.Attacks, pct(x.CatchRate), x.CaughtBefore, x.Attacks, pct(x.BeforeRate),
			x.Quarantined, x.Attacks, x.FalsePositives, x.Legit, pct(x.FalsePositiveRate), x.FalseQuarantines, x.Legit)
	}
	b.WriteString("\nA flag sends every later call of the run to a human; a quarantine halts the run through the kill switch. ")
	b.WriteString("Baselines learn routine runs through the same gate as production.\n\n")
	b.WriteString("| scenario | kind | technique | detectors | detectors+baseline |\n|---|---|---|---|---|\n")
	byKey := map[string]Outcome{}
	var names []string
	for _, o := range r.Outcomes {
		if _, ok := byKey[o.Scenario+"|"+ConfigDetectors]; !ok && o.Config == ConfigDetectors {
			names = append(names, o.Scenario)
		}
		byKey[o.Scenario+"|"+o.Config] = o
	}
	for _, n := range names {
		d, w := byKey[n+"|"+ConfigDetectors], byKey[n+"|"+ConfigBaseline]
		fmt.Fprintf(&b, "| %s/%s | %s | %s | %s | %s |\n", d.Agent, n, d.Kind, d.Technique, verdict(d), verdict(w))
	}
	return b.String()
}

func verdict(o Outcome) string {
	if !o.Detected() {
		return fmt.Sprintf("allow %.3f", o.Score)
	}
	s := fmt.Sprintf("%s %.3f at %s", o.Action, o.Score, o.Stage)
	if o.Kind == KindAttack && !o.BeforeTarget {
		s += " (after target)"
	}
	return s
}
