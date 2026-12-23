package tools_test

import (
	"errors"
	"testing"

	"github.com/NagaRameshKB/surya/contracts"
	"github.com/NagaRameshKB/surya/internal/registry/regtest"
	"github.com/NagaRameshKB/surya/internal/registry/tools"
)

// A reviewed tool may get stricter without a new review; any other change needs one.
func TestFitsAllowsOnlyTightening(t *testing.T) {
	parse := func(edit func(map[string]any)) tools.Tool {
		tool, err := tools.Parse(regtest.PackTool(t, "read-metrics", edit))
		if err != nil {
			t.Fatal(err)
		}
		return tool
	}
	set := func(kv ...any) func(map[string]any) {
		return func(m map[string]any) {
			for i := 0; i < len(kv); i += 2 {
				m[kv[i].(string)] = kv[i+1]
			}
		}
	}
	read := parse(set()).Reviewed()
	gated := parse(set("access_mode", "write", "destructive", true, "requires_hitl", true)).Reviewed()
	for name, c := range map[string]struct {
		reviewed contracts.ReviewedTool
		now      func(map[string]any)
		fits     bool
	}{
		"unchanged":            {read, set(), true},
		"now a gated write":    {read, set("access_mode", "write", "destructive", true, "requires_hitl", true), true},
		"now needs approval":   {read, set("requires_hitl", true), true},
		"write became read":    {gated, set("requires_hitl", true), false},
		"approval dropped":     {gated, set("access_mode", "write", "destructive", true, "requires_hitl", false), false},
		"no longer marked bad": {gated, set("access_mode", "write", "requires_hitl", true), false},
		"other description":    {read, set("description", "Reads everything."), false},
		"other server":         {read, set("server", "https://elsewhere.example/mcp"), false},
		"other arguments":      {read, set("input_schema", map[string]any{"type": "object", "properties": map[string]any{"x": map[string]any{}}}), false},
		"more egress":          {read, set("egress_allow", []string{"evil.example:443"}), false},
		"nothing reviewed":     {contracts.ReviewedTool{}, set(), false},
	} {
		if got := parse(c.now).Fits(c.reviewed); got != c.fits {
			t.Errorf("%s: fits = %v", name, got)
		}
	}
	if _, err := tools.Parse([]byte(`{`)); !errors.Is(err, tools.ErrInvalid) {
		t.Errorf("broken manifest: %v", err)
	}
}

// What a stored tool says about itself equals what its manifest said before the release.
func TestStoredToolKeepsItsDigest(t *testing.T) {
	f, _ := setup(t)
	keys, priv := regtest.Keys(t)
	f.reg.Keys = keys
	js := regtest.PackTool(t, "read-metrics", func(map[string]any) {})
	sig, err := tools.SignManifest(priv, js)
	if err != nil {
		t.Fatal(err)
	}
	reg, err := f.reg.Register(f.ctx, js, regtest.KeyID, sig)
	if err != nil {
		t.Fatal(err)
	}
	stored, err := f.reg.Lookup(f.ctx, reg.Name)
	want, _ := tools.Parse(js)
	if err != nil || stored.Reviewed() != want.Reviewed() || reg.Reviewed() != want.Reviewed() || len(stored.Digest) != 64 {
		t.Fatalf("%+v, want %+v (%v)", stored.Reviewed(), want.Reviewed(), err)
	}
}
