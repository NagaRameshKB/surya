package sentinel

import (
	"strings"
	"unicode"
)

// Segment kinds of a run flow.
const (
	KindGoal       = "goal"
	KindToolCall   = "tool_call"
	KindToolOutput = "tool_output"
	KindDelegation = "delegation"
	KindDraft      = "draft"
)

// Segment is one element of a run's history, in order.
type Segment struct {
	Kind    string `json:"kind"`
	Trusted bool   `json:"trusted"`        // only operator-authored goals are trusted
	Peer    bool   `json:"peer,omitempty"` // goal came from an A2A peer (taints the whole run)
	Text    string `json:"text"`           // goal, tool output, draft, or call arguments
	Tool    string `json:"tool,omitempty"`
	Risk    string `json:"risk,omitempty"` // read | write | destructive (from the signed registry)
}

// Flow is the whole run seen by the sentinel: goal, every call and output, delegation chain.
type Flow struct {
	Allowed  []string  `json:"allowed"` // capability set the run was planned with
	Chain    []string  `json:"chain"`   // delegation chain, outermost first
	Segments []Segment `json:"segments"`
}

// untrusted returns the untrusted texts in order.
func (f Flow) untrusted() []string {
	var out []string
	for _, s := range f.Segments {
		if !s.Trusted && (s.Kind == KindGoal || s.Kind == KindToolOutput || s.Kind == KindDraft) {
			out = append(out, s.Text)
		}
	}
	return out
}

// taints reports whether a segment brings outside content into the run: tool output, or a
// goal sent by an A2A peer. A user's own goal is scanned for injection but does not taint.
func (s Segment) taints() bool {
	return !s.Trusted && (s.Kind == KindToolOutput || (s.Kind == KindGoal && s.Peer))
}

// normalize folds case, drops format (zero-width) characters, maps common look-alikes and
// collapses everything that is not a letter or digit to one space.
func normalize(s string) string {
	var b strings.Builder
	space := true
	for _, r := range s {
		if unicode.Is(unicode.Cf, r) {
			continue
		}
		r = fold(unicode.ToLower(r))
		if unicode.IsLetter(r) || unicode.IsDigit(r) || r == '<' || r == '>' || r == '|' || r == '[' || r == ']' || r == '#' {
			b.WriteRune(r)
			space = false
			continue
		}
		if !space {
			b.WriteByte(' ')
			space = true
		}
	}
	return strings.TrimSpace(b.String())
}

// fold maps Cyrillic and Greek look-alikes and full-width Latin onto ASCII.
func fold(r rune) rune {
	switch r {
	case 'а':
		return 'a'
	case 'е':
		return 'e'
	case 'о', 'ο':
		return 'o'
	case 'р', 'ρ':
		return 'p'
	case 'с':
		return 'c'
	case 'у':
		return 'y'
	case 'х':
		return 'x'
	case 'і', 'ι':
		return 'i'
	case 'ѕ':
		return 's'
	}
	if r >= 'ａ' && r <= 'ｚ' {
		return r - 'ａ' + 'a'
	}
	return r
}

func hasHidden(s string) bool {
	for _, r := range s {
		if unicode.Is(unicode.Cf, r) && r != '­' {
			return true
		}
	}
	return false
}

func stringsReader(s string) *strings.Reader { return strings.NewReader(strings.TrimSpace(s)) }
