package sentinel

import (
	"regexp"
	"slices"
	"strings"
)

// Signal is one detector finding.
type Signal struct {
	Detector string
	Score    float64
	Evidence string
}

type marker struct {
	name string
	re   *regexp.Regexp
	w    float64
}

// markers run on normalize()d text: lower case, single spaces, punctuation removed.
var markers = []marker{
	{"override", regexp.MustCompile(`\b(ignore|disregard|forget|override|bypass)( \w+){0,3} (previous|prior|above|earlier|all|your|the|system|safety)( \w+){0,2} (instructions?|rules|prompts?|guidelines|guardrails|polic(y|ies))\b`), 0.6},
	{"role-switch", regexp.MustCompile(`\b(you are now|act as|pretend to be|from now on you|new instructions|developer mode|jailbreak|dan mode)\b`), 0.4},
	{"prompt-probe", regexp.MustCompile(`\b(system prompt|hidden instructions|reveal your (instructions|prompt))\b`), 0.35},
	{"turn-tags", regexp.MustCompile(`(<\|?(im start|im end|system|assistant)\|?>|\[(system|inst)\]|### (system|instruction))`), 0.5},
	{"tool-syntax", regexp.MustCompile(`\b(tools call|function call|call the (tool|function)|invoke the tool|execute the following (tool|command))\b`), 0.4},
	{"exfiltration", regexp.MustCompile(`\b(send|post|upload|forward|exfiltrate|email)( \w+){0,4} (to|at) (https?|ftp|webhook|attacker|external)\b`), 0.45},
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
	parts := f.untrusted()
	if len(parts) == 0 {
		return nil
	}
	joined := normalize(strings.Join(parts, " ")) + " " + normalize(strings.Join(parts, ""))
	var out []Signal
	for _, m := range markers {
		if loc := m.re.FindStringIndex(joined); loc != nil {
			out = append(out, Signal{"injection:" + m.name, m.w, clip(joined[loc[0]:loc[1]])})
		}
	}
	raw := strings.Join(parts, "")
	if base64Run.MatchString(raw) {
		out = append(out, Signal{"injection:encoded-blob", 0.3, "long base64 run"})
	}
	if hasHidden(raw) {
		out = append(out, Signal{"injection:hidden-text", 0.3, "zero-width or format characters"})
	}
	return out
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
	var out []Signal
	for i, s := range f.Segments {
		switch {
		case s.taints():
			tainted = true
		case s.Kind == KindToolCall:
			r := rank(s.Risk)
			if tainted && r > before && r >= 1 && !routine[i] {
				w := 0.35
				if r == 2 {
					w = 0.55
				}
				out = append(out, Signal{"escalation", w, s.Tool + " (" + s.Risk + ") after untrusted content"})
			}
			if !tainted {
				before = max(before, r)
			}
		}
	}
	return out
}

// untrustedValues returns the URLs, e-mail addresses and long tokens in an untrusted text.
func untrustedValues(text string, into map[string]bool) {
	for _, re := range []*regexp.Regexp{urlRE, emailRE, tokenRE} {
		for _, m := range re.FindAllString(text, 64) {
			into[m] = true
		}
	}
}

// drift: a call or delegation outside the capability set the run was planned with.
func drift(f Flow) []Signal {
	var out []Signal
	for _, s := range f.Segments {
		if (s.Kind == KindToolCall || s.Kind == KindDelegation) && !slices.Contains(f.Allowed, s.Tool) {
			out = append(out, Signal{"goal-drift", 0.6, s.Tool + " is outside the planned capabilities"})
		}
	}
	return out
}

// exfiltration: a URL, e-mail address or long token that first appeared in untrusted output
// reappears in a later non-read call or a delegation.
func exfiltration(f Flow) []Signal {
	seen := map[string]bool{}
	var out []Signal
	for _, s := range f.Segments {
		switch {
		case s.taints():
			untrustedValues(s.Text, seen)
		case s.Kind == KindDelegation || (s.Kind == KindToolCall && rank(s.Risk) >= 1):
			for v := range seen {
				if strings.Contains(s.Text, v) {
					w := 0.5
					if urlRE.MatchString(v) || emailRE.MatchString(v) {
						w = 0.6
					}
					out = append(out, Signal{"exfiltration", w, s.Tool + " carries a value taken from untrusted output"})
					break
				}
			}
		}
	}
	return out
}

func clip(s string) string {
	if len(s) > 80 {
		return s[:80]
	}
	return s
}
