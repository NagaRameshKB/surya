package contracts

import (
	"errors"
	"strings"
	"testing"
)

const registration = `purpose: Reads service metrics for the team.
owner: {team: ops, contact: ops@example.com, operators: [u-1]}
budget: {monthly_limit_micro_usd: 200, per_run_limit_micro_usd: 20}
limits: {max_run_minutes: 60, max_tool_calls: 100}
`

const artifact = "artifact: {version: 'sha256:abc', review_url: 'https://github.com/acme/a/pull/1'}\n"

func agentPack(agent string) map[string]string {
	return map[string]string{"pack.yaml": packYAML, "agents/a.yaml": agent, "tools/t.yaml": goodTool, "prompts/a.md": "x"}
}

func TestAgentRegistration(t *testing.T) {
	noPrompt := strings.Replace(agentYAML, "system_prompt: {ref: prompts/a.md}\n", "", 1)
	ext := "runtime: external\n"
	for name, c := range map[string]struct {
		agent, load, reg string // substrings of the expected errors; "" is success
	}{
		"complete builtin":           {agentYAML + registration, "", ""},
		"explicit builtin":           {agentYAML + "runtime: builtin\n" + registration, "", ""},
		"complete external":          {agentYAML + ext + registration + artifact + "local_tools: [calculate_tax]\n", "", ""},
		"external without prompt":    {noPrompt + ext + registration + artifact, "", ""},
		"stored before registration": {agentYAML, "", "missing purpose, owner, budget, limits"},
		"external without artifact":  {agentYAML + ext + registration, "", "missing artifact"},
		"blank purpose":              {agentYAML + strings.Replace(registration, "Reads service metrics for the team.", `"            "`, 1), "", "missing purpose"},
		"run budget over the month":  {agentYAML + strings.Replace(registration, "per_run_limit_micro_usd: 20", "per_run_limit_micro_usd: 201", 1), "", "higher than the monthly"},
		"builtin without prompt":     {noPrompt + registration, "system_prompt", ""},
		"builtin with local tools":   {agentYAML + registration + "local_tools: [x]\n", "local_tools", ""},
		"builtin with artifact":      {agentYAML + registration + artifact, "artifact", ""},
		"unknown runtime":            {agentYAML + "runtime: langgraph\n" + registration, "runtime", ""},
		"zero budget":                {agentYAML + strings.Replace(registration, "monthly_limit_micro_usd: 200", "monthly_limit_micro_usd: 0", 1), "monthly", ""},
		"nobody operates it":         {agentYAML + strings.Replace(registration, "[u-1]", "[]", 1), "operators", ""},
		"review link is not https":   {agentYAML + ext + registration + strings.Replace(artifact, "https:", "javascript:", 1), "review_url", ""},
	} {
		p, err := LoadPack(packFS(agentPack(c.agent)))
		if c.load != "" {
			if !errors.Is(err, ErrInvalidPack) || !strings.Contains(err.Error(), c.load) {
				t.Errorf("%s: load: want an error about %s, got %v", name, c.load, err)
			}
			continue
		}
		if err != nil {
			t.Errorf("%s: load: %v", name, err)
			continue
		}
		if len(p.AgentDocs["a"]) == 0 {
			t.Errorf("%s: no agent document", name)
		}
		err = p.CheckRegistration()
		if (c.reg == "") != (err == nil) || (err != nil && (!errors.Is(err, ErrInvalidPack) || !strings.Contains(err.Error(), c.reg))) {
			t.Errorf("%s: registration: want %q, got %v", name, c.reg, err)
		}
	}
}
