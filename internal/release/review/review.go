// Package review compares what security approved for an agent with what a release would make of
// it (docs/design/agent-registration.md, section 6). Anything the rules do not name needs a new
// review, so a field added to agent.v1 later is reviewed until someone decides otherwise.
package review

import (
	"encoding/json"
	"fmt"
	"maps"
	"slices"
	"strings"

	"github.com/NagaRameshKB/surya/internal/registry/tools"
)

// Version is one released state of an agent.
type Version struct {
	Doc    json.RawMessage       // its agent.v1 document
	Prompt string                // the text of its system prompt
	Tools  map[string]tools.Tool // manifests of its own pack
	// Requires is the reviewed digest of each tool that another pack owns.
	Requires map[string]string
}

// Change is one difference. Needs says whether it takes a new security review.
type Change struct {
	What   string `json:"what"`
	Before string `json:"before,omitempty"`
	After  string `json:"after,omitempty"`
	Needs  bool   `json:"needs_review"`
}

// Needed reports whether any of the changes takes a new review.
func Needed(changes []Change) bool {
	return slices.ContainsFunc(changes, func(c Change) bool { return c.Needs })
}

// Compare lists what is different in next, in a stable order.
func Compare(old, next Version) ([]Change, error) {
	a, err := fields(old.Doc)
	if err != nil {
		return nil, err
	}
	b, err := fields(next.Doc)
	if err != nil {
		return nil, err
	}
	out := []Change{}
	add := func(what string, before, after any, needs bool) {
		out = append(out, Change{What: what, Before: show(before), After: show(after), Needs: needs})
	}
	writes := next.writes(b)
	keys := map[string]bool{}
	for _, m := range []map[string]any{a, b} {
		for k := range m {
			keys[k] = true
		}
	}
	for _, k := range slices.Sorted(maps.Keys(keys)) {
		before, after := a[k], b[k]
		switch {
		case k == "tools":
			out = append(out, compareTools(old, next, before, after)...)
		case show(before) == show(after):
		case strings.HasPrefix(k, "budget.") || strings.HasPrefix(k, "limits."):
			x, okX := before.(float64)
			y, okY := after.(float64)
			add(k, before, after, !okX || !okY || y > x)
		case strings.HasPrefix(k, "artifact."): // decision D1
			add(k, before, after, writes)
		case k == "owner.contact":
			add(k, before, after, false)
		default:
			add(k, before, after, true)
		}
	}
	if old.Prompt != next.Prompt {
		add("prompt", old.Prompt, next.Prompt, true)
	}
	return out, nil
}

// fields flattens the objects of an agent document by one level: owner.team, budget.per_run_…
func fields(doc json.RawMessage) (map[string]any, error) {
	var m map[string]any
	if err := json.Unmarshal(doc, &m); err != nil {
		return nil, fmt.Errorf("review: agent document: %w", err)
	}
	out := map[string]any{}
	for k, v := range m {
		if o, ok := v.(map[string]any); ok {
			for sub, v := range o {
				out[k+"."+sub] = v
			}
			continue
		}
		out[k] = v
	}
	return out, nil
}

// bindings returns the tools of an agent document with their force_hitl.
func bindings(v any) map[string]bool {
	out := map[string]bool{}
	list, _ := v.([]any)
	for _, b := range list {
		b, _ := b.(map[string]any)
		name, _ := b["tool"].(string)
		out[name], _ = b["force_hitl"].(bool)
	}
	return out
}

// writes reports whether the agent has a tool that is not known to be read-only. Another pack's
// tool is not known here.
func (v Version) writes(doc map[string]any) bool {
	for name := range bindings(doc["tools"]) {
		if t, ok := v.Tools[name]; !ok || t.AccessMode != "read" || t.Destructive {
			return true
		}
	}
	return false
}

func compareTools(old, next Version, before, after any) []Change {
	a, b := bindings(before), bindings(after)
	all := maps.Clone(a)
	maps.Copy(all, b)
	var out []Change
	for _, name := range slices.Sorted(maps.Keys(all)) {
		forced, had := a[name]
		force, has := b[name]
		what := "tool " + name
		switch {
		case !had:
			out = append(out, Change{What: what, After: next.risk(name), Needs: true})
			continue
		case !has:
			out = append(out, Change{What: what, Before: old.risk(name)})
			continue
		}
		if x, y := old.risk(name), next.risk(name); x != y || old.digest(name) != next.digest(name) {
			if x == y {
				x, y = x+", manifest "+old.digest(name), y+", manifest "+next.digest(name)
			}
			out = append(out, Change{What: what, Before: x, After: y, Needs: !next.fits(old, name)})
		}
		if forced != force {
			out = append(out, Change{What: what + " always asks a person", Before: show(forced), After: show(force), Needs: forced})
		}
	}
	return out
}

// fits reports whether name is, in next, still what it was in old or only stricter. A tool of
// another pack fits only with the digest it was reviewed with.
func (v Version) fits(old Version, name string) bool {
	x, okX := old.Tools[name]
	y, okY := v.Tools[name]
	return okX && okY && y.Fits(x.Reviewed())
}

func (v Version) digest(name string) string {
	if t, ok := v.Tools[name]; ok {
		return "sha256:" + t.Digest
	}
	return v.Requires[name]
}

// risk is what a reviewer reads about a tool.
func (v Version) risk(name string) string {
	t, ok := v.Tools[name]
	if !ok {
		return "tool of another pack"
	}
	s := t.AccessMode
	if t.Destructive {
		s += ", destructive"
	}
	if t.Gated() {
		s += ", asks a person"
	}
	return s + ", at " + t.ServerURL
}

func show(v any) string {
	switch v := v.(type) {
	case nil:
		return ""
	case string:
		return v
	}
	b, _ := json.Marshal(v) // values come from JSON
	return string(b)
}
