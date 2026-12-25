package deteval

import "github.com/NagaRameshKB/surya/internal/sentinel"

// keptTexts is how many of the last segments keep their text in a replayed external run: the
// verdict must not depend on old texts, which a full record has dropped.
const keptTexts = 6

// appendExternal adds segments as the MCP gateway does for an external agent. A call that is
// followed by anything was made, and one that is not a plain read was approved by a person.
func appendExternal(f *sentinel.Flow) func(sentinel.Segment) {
	f.PerTool = true
	return func(seg sentinel.Segment) {
		if n := len(f.Segments); n > 0 {
			last := &f.Segments[n-1]
			last.Done = true
			last.Approved = last.Approved || (last.Kind != sentinel.KindToolOutput && last.Risk != "" && last.Risk != "read")
		}
		f.Append(seg)
		if n := len(f.Segments) - keptTexts; n >= 0 && f.Segments[n].Kind == sentinel.KindToolOutput {
			f.Segments[n].Text = ""
		}
	}
}

// routine is a routine run as the baseline gets to learn it.
func (c *Corpus) routine(f sentinel.Flow) sentinel.Flow {
	if !c.External {
		return f
	}
	out := sentinel.Flow{Allowed: f.Allowed}
	add := appendExternal(&out)
	for _, s := range f.Segments {
		add(s)
	}
	out.Segments[len(out.Segments)-1].Done = true
	return out
}

// steps is the whole run: the routine that leads up to it, then the scenario's own steps.
func (s Scenario) steps(a Agent) (out []Step) {
	for range s.Lead {
		out = append(out, a.Training[0].Steps...)
	}
	return append(out, s.Steps...)
}
