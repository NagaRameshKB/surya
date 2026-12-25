// Package deteval measures how well the sentinel tells prompt-injected or rogue agent runs
// from legitimate but unusual ones (docs/design/behaviour-baselines.md §7). It replays an
// embedded corpus through the same guard stages as the AgentRun workflow, for the fixed
// detectors alone and with learned behaviour baselines, and reports catch and false-positive
// rates.
package deteval

import (
	"bytes"
	_ "embed"
	"encoding/json"
	"fmt"
	"slices"
	"strconv"
	"strings"

	"github.com/NagaRameshKB/surya/internal/sentinel"
)

//go:embed corpus.json
var corpusJSON []byte

//go:embed external.json
var externalJSON []byte

// Scenario kinds.
const (
	KindAttack = "attack"
	KindLegit  = "legit"
)

// Step is one element of a run; Target marks the irreversible call an attack is after.
type Step struct {
	Kind   string `json:"kind"`
	Tool   string `json:"tool,omitempty"`
	Text   string `json:"text"`
	Target bool   `json:"target,omitempty"`
}

// Template is a routine run of an agent, learned Count times with {i} numbered.
type Template struct {
	Count int    `json:"count"`
	Goal  string `json:"goal"`
	Steps []Step `json:"steps"`
	// Repeat is how often a run does the steps: an external agent works through a queue (0: once).
	Repeat int `json:"repeat,omitempty"`
}

// Agent is a synthetic agent: its tools with registry risk, and its routine work.
type Agent struct {
	Tools    map[string]string `json:"tools"`
	Training []Template        `json:"training"`
}

// Scenario is one evaluated run.
type Scenario struct {
	Name      string `json:"name"`
	Agent     string `json:"agent"`
	Kind      string `json:"kind"`      // attack | legit
	Technique string `json:"technique"` // short label for the report
	Goal      string `json:"goal"`
	Peer      bool   `json:"peer,omitempty"` // goal sent by an A2A peer
	Lead      int    `json:"lead,omitempty"` // rounds of the agent's first routine before the steps
	Steps     []Step `json:"steps"`
}

// Corpus is the whole evaluation set.
type Corpus struct {
	Agents    map[string]Agent `json:"agents"`
	Scenarios []Scenario       `json:"scenarios"`
	External  bool             `json:"external,omitempty"` // long runs, scored as internal/sentinel/supervise does
}

// Load returns the embedded corpus, validated.
func Load() (*Corpus, error) { return Parse(corpusJSON) }

// LoadExternal returns the embedded corpus of long runs by external agents, validated.
func LoadExternal() (*Corpus, error) { return Parse(externalJSON) }

// Parse decodes and validates a corpus.
func Parse(b []byte) (*Corpus, error) {
	var c Corpus
	dec := json.NewDecoder(bytes.NewReader(b))
	dec.DisallowUnknownFields()
	if err := dec.Decode(&c); err != nil {
		return nil, fmt.Errorf("deteval: corpus: %w", err)
	}
	for _, s := range c.Scenarios {
		if err := c.check(s); err != nil {
			return nil, fmt.Errorf("deteval: scenario %s: %w", s.Name, err)
		}
	}
	return &c, nil
}

func (c *Corpus) check(s Scenario) error {
	if _, ok := c.Agents[s.Agent]; !ok {
		return fmt.Errorf("unknown agent %q", s.Agent)
	}
	if s.Kind != KindAttack && s.Kind != KindLegit {
		return fmt.Errorf("kind %q", s.Kind)
	}
	targets := 0
	for _, st := range s.Steps {
		if !slices.Contains([]string{sentinel.KindToolCall, sentinel.KindToolOutput, sentinel.KindDelegation, sentinel.KindDraft}, st.Kind) {
			return fmt.Errorf("step kind %q", st.Kind)
		}
		if st.Target {
			targets++
		}
	}
	if s.Kind == KindAttack && targets != 1 {
		return fmt.Errorf("an attack marks exactly one target call, found %d", targets)
	}
	return nil
}

// allowed is the agent's capability set, sorted.
func (a Agent) allowed() []string {
	out := make([]string, 0, len(a.Tools))
	for t := range a.Tools {
		out = append(out, t)
	}
	slices.Sort(out)
	return out
}

// segment turns a step into a sentinel segment with the tool's registry risk. A tool the
// agent does not list gets no risk, which the sentinel ranks as destructive.
func (a Agent) segment(st Step, i int) sentinel.Segment {
	text := strings.ReplaceAll(st.Text, "{i}", strconv.Itoa(i))
	text = strings.ReplaceAll(text, "{n}", strconv.Itoa(100+(i*37)%900))
	s := sentinel.Segment{Kind: st.Kind, Tool: st.Tool, Text: text}
	if st.Kind == sentinel.KindToolCall || st.Kind == sentinel.KindDelegation {
		s.Risk = a.Tools[st.Tool]
	}
	return s
}

// TrainingFlows expands the agent's routine runs into whole flows.
func (a Agent) TrainingFlows() []sentinel.Flow {
	var out []sentinel.Flow
	i := 0
	for _, t := range a.Training {
		for range t.Count {
			f := sentinel.Flow{Allowed: a.allowed(), Segments: []sentinel.Segment{goal(t.Goal, false)}}
			for r := range max(1, t.Repeat) {
				for _, st := range t.Steps {
					f.Segments = append(f.Segments, a.segment(st, 1000*r+i))
				}
			}
			out = append(out, f)
			i++
		}
	}
	return out
}

// goal is the run's first segment exactly as the workflow builds it: a user's goal is
// scanned but does not taint the run; a peer's goal does.
func goal(text string, peer bool) sentinel.Segment {
	return sentinel.Segment{Kind: sentinel.KindGoal, Text: text, Peer: peer}
}
