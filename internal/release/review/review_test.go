package review_test

import (
	"encoding/json"
	"slices"
	"testing"

	"github.com/NagaRameshKB/surya/internal/registry/regtest"
	"github.com/NagaRameshKB/surya/internal/registry/tools"
	"github.com/NagaRameshKB/surya/internal/release/review"
)

const (
	reader = "demo-ops/read_metrics"
	writer = "demo-ops/restart_service"
	shared = "billing/refund"
)

func tool(t *testing.T, file string, edit func(map[string]any)) tools.Tool {
	t.Helper()
	out, err := tools.Parse(regtest.PackTool(t, file, edit))
	if err != nil {
		t.Fatal(err)
	}
	return out
}

// base is an external agent with the given tools.
func base(t *testing.T, names ...string) review.Version {
	return review.Version{
		Doc: json.RawMessage(regtest.ExternalAgent("refunds", names...)), Prompt: "Be careful.",
		Tools:    map[string]tools.Tool{reader: tool(t, "read-metrics", nil), writer: tool(t, "restart-service", nil)},
		Requires: map[string]string{shared: "sha256:one"},
	}
}

func set(path, key string, v any) func(map[string]any) {
	return func(m map[string]any) {
		if path != "" {
			m = m[path].(map[string]any)
		}
		m[key] = v
	}
}

func TestCompare(t *testing.T) {
	all := []string{reader, writer, shared}
	for name, c := range map[string]struct {
		tools []string // of the agent before; default all
		doc   func(map[string]any)
		other func(*review.Version)
		what  string // the one expected change; "" for none
		needs bool
	}{
		"nothing":               {},
		"purpose":               {doc: set("", "purpose", "Something else."), what: "purpose", needs: true},
		"operators":             {doc: set("owner", "operators", []string{"u-1", "u-2"}), what: "owner.operators", needs: true},
		"team":                  {doc: set("owner", "team", "other"), what: "owner.team", needs: true},
		"contact":               {doc: set("owner", "contact", "new@example.com"), what: "owner.contact"},
		"local tool":            {doc: set("", "local_tools", []string{"shell"}), what: "local_tools", needs: true},
		"runtime":               {doc: set("", "runtime", "builtin"), what: "runtime", needs: true},
		"a field of the future": {doc: set("", "can_fly", true), what: "can_fly", needs: true},
		"higher budget":         {doc: set("budget", "monthly_limit_micro_usd", 1000001), what: "budget.monthly_limit_micro_usd", needs: true},
		"lower budget":          {doc: set("budget", "monthly_limit_micro_usd", 999999), what: "budget.monthly_limit_micro_usd"},
		"higher limit":          {doc: set("limits", "max_tool_calls", 101), what: "limits.max_tool_calls", needs: true},
		"lower limit":           {doc: set("limits", "max_run_minutes", 5), what: "limits.max_run_minutes"},
		"no limit any more":     {doc: func(m map[string]any) { delete(m["limits"].(map[string]any), "max_tool_calls") }, what: "limits.max_tool_calls", needs: true},
		"version, writes":       {doc: set("artifact", "version", "v2"), what: "artifact.version", needs: true},
		"version, only reads":   {tools: []string{reader}, doc: set("artifact", "version", "v2"), what: "artifact.version"},
		"version, unknown tool": {tools: []string{reader, shared}, doc: set("artifact", "version", "v2"), what: "artifact.version", needs: true},
		"prompt":                {other: func(v *review.Version) { v.Prompt = "Be bold." }, what: "prompt", needs: true},
		"tool added":            {tools: []string{reader}, doc: set("", "tools", []any{map[string]any{"tool": reader}, map[string]any{"tool": writer}}), what: "tool " + writer, needs: true},
		"tool removed":          {tools: []string{reader, writer}, doc: set("", "tools", []any{map[string]any{"tool": reader}}), what: "tool " + writer},
		"tool now asks a person": {
			tools: []string{reader}, doc: set("", "tools", []any{map[string]any{"tool": reader, "force_hitl": true}}),
			what: "tool " + reader + " always asks a person",
		},
		"tool made stricter": {other: func(v *review.Version) {
			v.Tools[reader] = tool(t, "read-metrics", set("", "requires_hitl", true))
		}, what: "tool " + reader},
		"tool made riskier": {other: func(v *review.Version) {
			v.Tools[writer] = tool(t, "restart-service", set("", "access_mode", "read"))
		}, what: "tool " + writer, needs: true},
		"tool described anew": {other: func(v *review.Version) {
			v.Tools[reader] = tool(t, "read-metrics", set("", "description", "Reads and posts metrics."))
		}, what: "tool " + reader, needs: true},
		"shared tool reviewed anew": {other: func(v *review.Version) { v.Requires = map[string]string{shared: "sha256:two"} }, what: "tool " + shared, needs: true},
	} {
		if c.tools == nil {
			c.tools = all
		}
		old, next := base(t, c.tools...), base(t, c.tools...)
		if c.doc != nil {
			var m map[string]any
			if err := json.Unmarshal(next.Doc, &m); err != nil {
				t.Fatal(err)
			}
			c.doc(m)
			next.Doc, _ = json.Marshal(m)
		}
		if c.other != nil {
			c.other(&next)
		}
		got, err := review.Compare(old, next)
		if err != nil {
			t.Fatalf("%s: %v", name, err)
		}
		if c.what == "" {
			if len(got) != 0 {
				t.Errorf("%s: %+v", name, got)
			}
			continue
		}
		if len(got) != 1 || got[0].What != c.what || got[0].Needs != c.needs || review.Needed(got) != c.needs || got[0].Before == got[0].After {
			t.Errorf("%s: %+v", name, got)
		}
	}
}

// A person no longer being asked is a new risk even though the tool itself did not change.
func TestDroppingForcedApprovalNeedsReview(t *testing.T) {
	old, next := base(t, reader), base(t, reader)
	var m map[string]any
	_ = json.Unmarshal(old.Doc, &m)
	set("", "tools", []any{map[string]any{"tool": reader, "force_hitl": true}})(m)
	old.Doc, _ = json.Marshal(m)
	got, err := review.Compare(old, next)
	if err != nil || !slices.ContainsFunc(got, func(c review.Change) bool { return c.Needs }) {
		t.Fatalf("%+v %v", got, err)
	}
}

func TestCompareRefusesBrokenDocuments(t *testing.T) {
	good := base(t, reader)
	bad := good
	bad.Doc = json.RawMessage(`[`)
	for _, p := range [][2]review.Version{{good, bad}, {bad, good}} {
		if _, err := review.Compare(p[0], p[1]); err == nil {
			t.Error("compared a broken document")
		}
	}
}
