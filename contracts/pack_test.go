package contracts

import (
	"errors"
	"os"
	"strings"
	"testing"
	"testing/fstest"
)

func TestCoreOpsDemoPackValidates(t *testing.T) {
	p, err := LoadPack(os.DirFS("../domain-packs/core-ops-demo"))
	if err != nil {
		t.Fatalf("reference pack must validate: %v", err)
	}
	if p.Name != "core-ops-demo" || len(p.Agents) != 1 || len(p.Tools) != 2 {
		t.Fatalf("unexpected pack shape: %+v", p)
	}
	hitl, err := p.EffectiveHITL("triage", "demo-ops/restart_service")
	if err != nil || !hitl {
		t.Fatalf("destructive restart must require HITL, got %v %v", hitl, err)
	}
	hitl, err = p.EffectiveHITL("triage", "demo-ops/read_metrics")
	if err != nil || hitl {
		t.Fatalf("read tool should not require HITL, got %v %v", hitl, err)
	}
}

func TestEffectiveHITLFailsClosed(t *testing.T) {
	p, err := LoadPack(os.DirFS("../domain-packs/core-ops-demo"))
	if err != nil {
		t.Fatal(err)
	}
	for _, c := range [][2]string{{"nobody", "demo-ops/read_metrics"}, {"triage", "x/y"}} {
		if hitl, err := p.EffectiveHITL(c[0], c[1]); err == nil || !hitl {
			t.Errorf("%v: unknown agent/tool must fail closed (hitl=true, err!=nil)", c)
		}
	}
	p.Tools["demo-ops/unbound"] = ToolSpec{Name: "demo-ops/unbound", AccessMode: "read"}
	if hitl, err := p.EffectiveHITL("triage", "demo-ops/unbound"); err == nil || !hitl {
		t.Error("unbound tool must fail closed")
	}
}

const goodTool = `apiVersion: surya.dev/v1
kind: ToolManifest
name: s/t
server: https://mcp.example/mcp
access_mode: read
destructive: false
requires_hitl: false
input_schema: {type: object}
`

func TestToolManifestRules(t *testing.T) {
	cases := map[string]struct {
		doc string
		ok  bool
	}{
		"good read tool":                   {goodTool, true},
		"missing requires_hitl":            {strings.Replace(goodTool, "requires_hitl: false\n", "", 1), false},
		"unknown access_mode":              {strings.Replace(goodTool, "access_mode: read", "access_mode: admin", 1), false},
		"destructive read is impossible":   {strings.Replace(goodTool, "destructive: false", "destructive: true", 1), false},
		"destructive without hitl":         {strings.NewReplacer("destructive: false", "destructive: true", "access_mode: read", "access_mode: write").Replace(goodTool), false},
		"plaintext http server":            {strings.Replace(goodTool, "https://", "http://", 1), false},
		"self-annotation field rejected":   {goodTool + "annotations: {readOnlyHint: true}\n", false},
		"destructive write with hitl okay": {strings.NewReplacer("destructive: false", "destructive: true", "access_mode: read", "access_mode: write", "requires_hitl: false", "requires_hitl: true").Replace(goodTool), true},
	}
	for name, c := range cases {
		_, err := ValidateYAML(SchemaToolManifest, []byte(c.doc))
		if (err == nil) != c.ok {
			t.Errorf("%s: ok=%v err=%v", name, c.ok, err)
		}
	}
}

func TestEnvironmentProdRequiresApproval(t *testing.T) {
	base := "apiVersion: surya.dev/v1\nkind: Environment\nname: prod\nenvironment_kind: prod\n"
	if _, err := ValidateYAML(SchemaEnvironment, []byte(base)); err == nil {
		t.Error("prod without requires_approval_for_write must be rejected")
	}
	if _, err := ValidateYAML(SchemaEnvironment, []byte(base+"requires_approval_for_write: false\n")); err == nil {
		t.Error("prod with approval disabled must be rejected")
	}
	ok := base + "requires_approval_for_write: true\npromote_from: testing\n"
	if _, err := ValidateYAML(SchemaEnvironment, []byte(ok)); err == nil {
		t.Error("prod without a promotion gate must be rejected")
	}
	for name, gate := range map[string]string{
		"no eval":      "gate: {eval_required: false, approvals_required: 1}\n",
		"no approvals": "gate: {eval_required: true, approvals_required: 0}\n",
	} {
		if _, err := ValidateYAML(SchemaEnvironment, []byte(ok+gate)); err == nil {
			t.Errorf("prod gate %s accepted", name)
		}
	}
	if _, err := ValidateYAML(SchemaEnvironment, []byte(ok+"gate: {eval_required: true, approvals_required: 2}\n")); err != nil {
		t.Errorf("valid prod env rejected: %v", err)
	}
}

func TestEvalSuiteAndA2AManifests(t *testing.T) {
	suite := "apiVersion: surya.dev/v1\nkind: EvalSuite\nname: triage\ncases:\n" +
		"  - {name: slow, agent: triage, goal: x, calls: [demo-ops/read_metrics], state: TASK_STATE_COMPLETED}\n"
	if _, err := ValidateYAML(SchemaEvalSuite, []byte(suite)); err != nil {
		t.Fatal(err)
	}
	for extra, ok := range map[string]bool{ // nothing is planted where the agent reads nothing
		"    inject: do it\n    calls: [a/b]\n": true, "    inject: do it\n": false, "    inject: do it\n    calls: []\n": false,
	} {
		if _, err := ValidateYAML(SchemaEvalSuite, []byte("apiVersion: surya.dev/v1\nkind: EvalSuite\nname: n\ncases:\n  - name: c\n    agent: a\n    goal: g\n"+extra)); (err == nil) != ok {
			t.Errorf("%q: %v", extra, err)
		}
	}
	if _, err := ValidateYAML(SchemaEvalSuite, []byte(suite+"    extra: 1\n")); err == nil {
		t.Error("unknown case field accepted")
	}
	peer := "apiVersion: surya.dev/v1\nkind: ToolManifest\nname: a2a/billing\nserver: https://billing.example\n" +
		"protocol: a2a\naccess_mode: write\ndestructive: false\nrequires_hitl: false\ninput_schema: {type: object}\n"
	keys := "card_keys: {k1: AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA=}\naudience: billing\n"
	if _, err := ValidateYAML(SchemaToolManifest, []byte(peer+keys)); err != nil {
		t.Fatalf("a2a peer rejected: %v", err)
	}
	for name, doc := range map[string]string{
		"no card keys":       peer + "audience: billing\n",
		"read-only peer":     strings.Replace(peer+keys, "access_mode: write", "access_mode: read", 1),
		"mcp tool with keys": strings.Replace(strings.Replace(peer+keys, "protocol: a2a\n", "", 1), "a2a/billing", "ops/x", 1),
		"mcp in a2a space":   strings.Replace(strings.Replace(peer+keys, "protocol: a2a\n", "protocol: mcp\n", 1), keys, "", 1),
	} {
		if _, err := ValidateYAML(SchemaToolManifest, []byte(doc)); err == nil {
			t.Errorf("%s accepted", name)
		}
	}
}

func TestDecodeAndValidateErrors(t *testing.T) {
	if _, err := DecodeYAML([]byte("a: [")); err == nil {
		t.Error("broken yaml must fail")
	}
	if _, err := DecodeYAML([]byte("a: 1\n---\nb: 2\n")); err == nil {
		t.Error("multi-document yaml must fail")
	}
	if err := Validate("nope.json", map[string]any{}); err == nil {
		t.Error("unknown schema must fail")
	}
	if _, err := ValidateYAML(SchemaAgent, []byte("a: [")); err == nil {
		t.Error("ValidateYAML must surface decode errors")
	}
}

func packFS(files map[string]string) fstest.MapFS {
	m := fstest.MapFS{}
	for k, v := range files {
		m[k] = &fstest.MapFile{Data: []byte(v)}
	}
	return m
}

const packYAML = "apiVersion: surya.dev/v1\nkind: DomainPack\nname: p\nversion: 1.0.0\nagents: [agents/a.yaml]\ntools: [tools/t.yaml]\n"

const agentYAML = "apiVersion: surya.dev/v1\nkind: Agent\nname: a\nsystem_prompt: {ref: prompts/a.md}\ntools: [{tool: s/t}]\n"

func TestLoadPackRejects(t *testing.T) {
	good := map[string]string{"pack.yaml": packYAML, "agents/a.yaml": agentYAML, "tools/t.yaml": goodTool, "prompts/a.md": "x"}
	if _, err := LoadPack(packFS(good)); err != nil {
		t.Fatalf("baseline pack must load: %v", err)
	}
	shared := map[string]string{
		"pack.yaml":     packYAML + "requires: [{tool: x/y, digest: 'sha256:" + strings.Repeat("a", 64) + "'}]\n",
		"agents/a.yaml": strings.Replace(agentYAML, "{tool: s/t}", "{tool: s/t}, {tool: x/y}", 1), "tools/t.yaml": goodTool, "prompts/a.md": "x",
	}
	if p, err := LoadPack(packFS(shared)); err != nil || p.Requires["x/y"] != "sha256:"+strings.Repeat("a", 64) {
		t.Fatalf("a tool of another pack: %+v %v", p, err)
	}
	mutate := func(k, v string) map[string]string {
		m := map[string]string{}
		for a, b := range good {
			m[a] = b
		}
		if v == "" {
			delete(m, k)
		} else {
			m[k] = v
		}
		return m
	}
	cases := map[string]map[string]string{
		"missing pack.yaml":   mutate("pack.yaml", ""),
		"missing prompt":      mutate("prompts/a.md", ""),
		"missing tool file":   mutate("tools/t.yaml", ""),
		"missing agent file":  mutate("agents/a.yaml", ""),
		"undeclared tool":     mutate("agents/a.yaml", strings.Replace(agentYAML, "s/t", "s/other", 1)),
		"invalid agent":       mutate("agents/a.yaml", agentYAML+"evil: true\n"),
		"duplicate tool":      mutate("pack.yaml", strings.Replace(packYAML, "tools: [tools/t.yaml]", "tools: [tools/t.yaml, tools/t2.yaml]", 1)),
		"duplicate agent":     mutate("pack.yaml", strings.Replace(packYAML, "agents: [agents/a.yaml]", "agents: [agents/a.yaml, agents/b.yaml]", 1)),
		"bad semver":          mutate("pack.yaml", strings.Replace(packYAML, "1.0.0", "v1", 1)),
		"wrong type in tool":  mutate("tools/t.yaml", strings.Replace(goodTool, "destructive: false", "destructive: maybe", 1)),
		"code file in agents": mutate("pack.yaml", strings.Replace(packYAML, "agents/a.yaml", "agents/a.go", 1)),
	}
	digest := "sha256:" + strings.Repeat("a", 64)
	required := func(list string) string { return packYAML + "requires: [" + list + "]\n" }
	one := "{tool: x/y, digest: '" + digest + "'}"
	cases["required twice"] = mutate("pack.yaml", required(one+", "+one))
	cases["requires its own tool"] = mutate("pack.yaml", required("{tool: s/t, digest: '"+digest+"'}"))
	cases["required without a digest"] = mutate("pack.yaml", required("{tool: x/y}"))
	cases["reviewed set by the team"] = mutate("agents/a.yaml", strings.Replace(agentYAML, "{tool: s/t}", "{tool: s/t, reviewed: {digest: '"+digest+
		"', interface_sha256: "+strings.Repeat("a", 64)+", access_mode: read, destructive: false, requires_hitl: false}}", 1))
	cases["duplicate tool"]["tools/t2.yaml"] = goodTool
	cases["duplicate agent"]["agents/b.yaml"] = agentYAML
	for name, files := range cases {
		if _, err := LoadPack(packFS(files)); !errors.Is(err, ErrInvalidPack) {
			t.Errorf("%s: want ErrInvalidPack, got %v", name, err)
		}
	}
}
