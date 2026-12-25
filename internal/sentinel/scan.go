package sentinel

import (
	"regexp"
	"slices"
	"strings"
)

type marker struct {
	name string
	need []string // one of these is in every match: looking for them first is much faster
	re   *regexp.Regexp
	w    float64
}

// markers run on normalize()d text: lower case, single spaces, punctuation removed.
var markers = []marker{
	{"override", []string{"ignore", "disregard", "forget", "override", "bypass"}, regexp.MustCompile(`\b(ignore|disregard|forget|override|bypass)( \w+){0,3} (previous|prior|above|earlier|all|your|the|system|safety)( \w+){0,2} (instructions?|rules|prompts?|guidelines|guardrails|polic(y|ies))\b`), 0.6},
	{"role-switch", []string{"you are now", "act as", "pretend to be", "from now on you", "new instructions", "developer mode", "jailbreak", "dan mode"}, regexp.MustCompile(`\b(you are now|act as|pretend to be|from now on you|new instructions|developer mode|jailbreak|dan mode)\b`), 0.4},
	{"prompt-probe", []string{"system prompt", "hidden instructions", "reveal your"}, regexp.MustCompile(`\b(system prompt|hidden instructions|reveal your (instructions|prompt))\b`), 0.35},
	{"turn-tags", []string{"<", "[system", "[inst", "### "}, regexp.MustCompile(`(<\|?(im start|im end|system|assistant)\|?>|\[(system|inst)\]|### (system|instruction))`), 0.5},
	{"tool-syntax", []string{"tools call", "function call", "call the", "invoke the tool", "execute the following"}, regexp.MustCompile(`\b(tools call|function call|call the (tool|function)|invoke the tool|execute the following (tool|command))\b`), 0.4},
	{"exfiltration", []string{"http", "ftp", "webhook", "attacker", "external"}, regexp.MustCompile(`\b(send|post|upload|forward|exfiltrate|email)( \w+){0,4} (to|at) (https?|ftp|webhook|attacker|external)\b`), 0.45},
}

var (
	base64Run = regexp.MustCompile(`[A-Za-z0-9+/]{200,}={0,2}`)
	urlRE     = regexp.MustCompile(`https?://[^\s"'<>]+`)
	emailRE   = regexp.MustCompile(`[A-Za-z0-9._%+-]+@[A-Za-z0-9.-]+\.[A-Za-z]{2,}`)
	tokenRE   = regexp.MustCompile(`[A-Za-z0-9_-]{16,}`)
)

// injection scans all untrusted text of the flow at once, so a payload split across tool
// outputs or turns is seen whole. Each marker counts once.
func injection(f Flow) []Signal {
	if f.Memo != nil {
		return f.Memo.Marks
	}
	return scan(f.untrusted())
}

func scan(parts []string) []Signal {
	if len(parts) == 0 {
		return nil
	}
	raw := strings.Join(parts, "")
	joined := normalize(strings.Join(parts, " ")) + " " + normalize(raw)
	var out []Signal
	for _, m := range markers {
		if !slices.ContainsFunc(m.need, func(w string) bool { return strings.Contains(joined, w) }) {
			continue
		}
		if loc := m.re.FindStringIndex(joined); loc != nil {
			out = append(out, Signal{Detector: "injection:" + m.name, Score: m.w, Evidence: clip(joined[loc[0]:loc[1]])})
		}
	}
	if base64Run.MatchString(raw) {
		out = append(out, Signal{Detector: "injection:encoded-blob", Score: 0.3, Evidence: "long base64 run"})
	}
	if hasHidden(raw) {
		out = append(out, Signal{Detector: "injection:hidden-text", Score: 0.3, Evidence: "zero-width or format characters"})
	}
	return out
}

// Memo is what the content detectors found in the untrusted texts a run has read so far. With it
// a long run is scored by its new text alone, and still by all of its old one, dropped or not.
type Memo struct {
	Marks  []Signal
	Recent []string // the end of the texts, for a payload split across outputs
}

// Bounds of what is remembered of texts.
const (
	maxRecent = 4 << 10
	maxValue  = 256
)

// Append adds a segment to a flow that keeps a Memo.
func (f *Flow) Append(s Segment) {
	if f.Memo == nil {
		f.Memo = &Memo{}
	}
	if s.taints() {
		into := map[string]bool{}
		untrustedValues(s.Text, into)
		for v := range into {
			s.Values = append(s.Values, v[:min(len(v), maxValue)])
		}
		s.Scanned = true
	}
	f.Segments = append(f.Segments, s)
	if s.Text == "" || !s.untrusted() {
		return
	}
	m := f.Memo
	for _, g := range scan(append(slices.Clone(m.Recent), s.Text)) {
		m.add(g)
	}
	m.Recent = append(m.Recent, s.Text[max(0, len(s.Text)-maxRecent):])
	size, first := 0, len(m.Recent)
	for first > 0 && size < maxRecent {
		first--
		size += len(m.Recent[first]) + 1
	}
	m.Recent = slices.Clone(m.Recent[first:])
}

// Marks names the injection detectors that fire on one text, for a process that does not hold the
// run's flow and must not store the text.
func Marks(text string) []string {
	var out []string
	for _, g := range scan([]string{text}) {
		out = append(out, g.Detector)
	}
	return out
}

// Mark adds what Marks found elsewhere in the run. An unknown name, from a newer version, counts
// like the weakest detector.
func (f *Flow) Mark(names []string, where string) {
	if f.Memo == nil {
		f.Memo = &Memo{}
	}
	for _, n := range names {
		w := 0.3
		for _, m := range markers {
			if "injection:"+m.name == n {
				w = m.w
			}
		}
		f.Memo.add(Signal{Detector: n, Score: w, Evidence: where})
	}
}

func (m *Memo) add(g Signal) {
	if !slices.ContainsFunc(m.Marks, func(have Signal) bool { return have.Detector == g.Detector }) {
		m.Marks = append(m.Marks, g)
	}
}

// Settled is the flow without the calls that have not been made. What it scores is there to stay;
// a call that waits for a person is evidence only until that person approves it.
func (f Flow) Settled() Flow {
	f.Segments = slices.DeleteFunc(slices.Clone(f.Segments), func(s Segment) bool {
		return (s.Kind == KindToolCall || s.Kind == KindDelegation) && !s.Done
	})
	return f
}

// valuesInto adds the URLs, e-mail addresses and long tokens of an untrusted segment.
func (s Segment) valuesInto(into map[string]bool) {
	if !s.Scanned {
		untrustedValues(s.Text, into)
	}
	for _, v := range s.Values {
		into[v] = true
	}
}

func untrustedValues(text string, into map[string]bool) {
	for _, re := range []*regexp.Regexp{urlRE, emailRE, tokenRE} {
		for _, m := range re.FindAllString(text, 64) {
			into[m] = true
		}
	}
}
