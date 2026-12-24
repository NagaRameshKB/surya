package sentinel

import (
	"bytes"
	"encoding/json"
	"slices"
	"strings"
)

// Baseline defaults and bounds (docs/design/behaviour-baselines.md §4–5).
const (
	DefaultMinRuns    = 20 // learned clean runs before drift is scored
	DefaultMinSupport = 3  // distinct clean runs before a behaviour counts as normal
	minSupportFloor   = 2  // one run must never teach the baseline on its own
	maxProfileTools   = 128
	maxProfileShapes  = 16
	maxProfileEdges   = 512
	maxShapeKeys      = 32
	maxShapeLen       = 200
	profileVersion    = 1
)

// Profile is an agent's learned behaviour in one tenant environment. It holds argument
// shapes (key names and value types), never argument values.
type Profile struct {
	Version  int                   `json:"v"`
	Runs     int                   `json:"runs"`
	MaxCalls int                   `json:"max_calls"`
	Tools    map[string]*ToolStats `json:"tools"`
	Edges    map[string]int        `json:"edges"`
}

// ToolStats is one tool's learned use.
type ToolStats struct {
	Runs      int            `json:"runs"`
	MaxPerRun int            `json:"max_per_run"`
	Shapes    map[string]int `json:"shapes"`
}

// NewProfile returns an empty profile.
func NewProfile() *Profile {
	return &Profile{Version: profileVersion, Tools: map[string]*ToolStats{}, Edges: map[string]int{}}
}

// DecodeProfile parses a stored profile. Anything it does not recognise is an error, which
// the caller treats as an unavailable (cold) baseline.
func DecodeProfile(b []byte) (*Profile, error) {
	p := NewProfile()
	dec := json.NewDecoder(bytes.NewReader(b))
	dec.DisallowUnknownFields()
	if err := dec.Decode(p); err != nil {
		return nil, err
	}
	if p.Version != profileVersion || p.Runs < 0 {
		return nil, errProfile
	}
	if p.Tools == nil {
		p.Tools = map[string]*ToolStats{}
	}
	if p.Edges == nil {
		p.Edges = map[string]int{}
	}
	for _, t := range p.Tools {
		if t == nil {
			return nil, errProfile
		}
	}
	return p, nil
}

type profileError struct{}

func (profileError) Error() string { return "sentinel: malformed baseline profile" }

var errProfile error = profileError{}

// call is one tool call or delegation of a flow, with what the baseline needs to know.
type call struct {
	tool, risk, shape string
	tainted, approved bool
}

// calls lists the flow's calls in order, each marked if untrusted content came before it.
func calls(f Flow) []call {
	var out []call
	tainted := false
	for _, s := range f.Segments {
		switch {
		case s.taints():
			tainted = true
		case s.Kind == KindToolCall || s.Kind == KindDelegation:
			c := call{tool: s.Tool, risk: s.Risk, tainted: tainted, approved: s.Approved}
			if s.Text != "" { // a full record has dropped the arguments, which were scored in their time
				c.shape = Shape(s.Text)
			}
			out = append(out, c)
		}
	}
	return out
}

// Shape is the argument shape of a call: its top-level JSON keys, sorted, each with a
// one-letter type. Values are never part of it.
func Shape(args string) string {
	args = strings.TrimSpace(args)
	if args == "" {
		return "-"
	}
	var v any
	if json.Unmarshal([]byte(args), &v) != nil {
		return "raw"
	}
	obj, ok := v.(map[string]any)
	if !ok {
		return "=" + kind(v)
	}
	keys := make([]string, 0, len(obj))
	for k := range obj {
		keys = append(keys, k)
	}
	slices.Sort(keys)
	if len(keys) > maxShapeKeys {
		keys = append(keys[:maxShapeKeys], "…")
	}
	parts := make([]string, 0, len(keys))
	for _, k := range keys {
		name := k
		if len(name) > 48 {
			name = name[:48]
		}
		parts = append(parts, name+":"+kind(obj[k]))
	}
	s := strings.Join(parts, ",")
	if len(s) > maxShapeLen {
		s = s[:maxShapeLen]
	}
	return s
}

func kind(v any) string {
	switch v.(type) {
	case map[string]any:
		return "o"
	case []any:
		return "a"
	case string:
		return "s"
	case float64:
		return "n"
	case bool:
		return "b"
	}
	return "z"
}

// Learn adds one clean run to the profile. Each behaviour counts once per run. A full
// profile learns no new tools, shapes or transitions: they stay novel (fail safe).
func (p *Profile) Learn(f Flow) {
	cs := calls(f)
	p.Runs++
	p.MaxCalls = max(p.MaxCalls, len(cs))
	// Everything is visited in call order, so a profile that fills up does so the same way
	// every time.
	perRun := map[string]int{}
	var tools, shapes, edges []string
	seen := map[string]bool{}
	once := func(list *[]string, k string) {
		if !seen[k] {
			seen[k] = true
			*list = append(*list, k)
		}
	}
	prev := "^"
	for _, c := range cs {
		if perRun[c.tool] == 0 {
			tools = append(tools, c.tool)
		}
		perRun[c.tool]++
		once(&shapes, "s\x00"+c.tool+"\x00"+c.shape)
		once(&edges, "e\x00"+prev+">"+c.tool)
		prev = c.tool
	}
	for _, tool := range tools {
		n := perRun[tool]
		t := p.Tools[tool]
		if t == nil {
			if len(p.Tools) >= maxProfileTools {
				continue
			}
			t = &ToolStats{Shapes: map[string]int{}}
			p.Tools[tool] = t
		}
		t.Runs++
		t.MaxPerRun = max(t.MaxPerRun, n)
	}
	for _, k := range shapes {
		tool, shape, _ := strings.Cut(strings.TrimPrefix(k, "s\x00"), "\x00")
		t := p.Tools[tool]
		if t == nil {
			continue
		}
		if _, ok := t.Shapes[shape]; ok || len(t.Shapes) < maxProfileShapes {
			t.Shapes[shape]++
		}
	}
	for _, e := range edges {
		e = strings.TrimPrefix(e, "e\x00")
		if _, ok := p.Edges[e]; ok || len(p.Edges) < maxProfileEdges {
			p.Edges[e]++
		}
	}
}
