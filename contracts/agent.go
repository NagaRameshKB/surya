package contracts

import (
	"fmt"
	"slices"
	"strings"
)

// AgentSpec is an agent.v1 document: the agent's reviewed registration record
// (docs/design/agent-registration.md, section 4).
type AgentSpec struct {
	Name         string               `json:"name"`
	Runtime      string               `json:"runtime"` // "" or "builtin" | "external"
	Purpose      string               `json:"purpose"`
	Owner        *AgentOwner          `json:"owner"`
	SystemPrompt struct{ Ref string } `json:"system_prompt"`
	Tools        []ToolBinding        `json:"tools"`
	LocalTools   []string             `json:"local_tools"`
	Budget       *AgentBudget         `json:"budget"`
	Limits       *AgentLimits         `json:"limits"`
	Artifact     *AgentArtifact       `json:"artifact"`
}

// AgentOwner names the team that answers for an agent. Operators are the login subjects of
// the people who build or launch it.
type AgentOwner struct {
	Team      string   `json:"team"`
	Contact   string   `json:"contact"`
	Operators []string `json:"operators"`
}

// AgentBudget is the reviewed maximum spend of one agent in each environment.
type AgentBudget struct {
	MonthlyLimitMicroUSD int64 `json:"monthly_limit_micro_usd"`
	PerRunLimitMicroUSD  int64 `json:"per_run_limit_micro_usd"`
}

// AgentLimits bounds one run.
type AgentLimits struct {
	MaxRunMinutes int `json:"max_run_minutes"`
	MaxToolCalls  int `json:"max_tool_calls"`
}

// AgentArtifact is the reviewed version of an external agent and its team's code review.
type AgentArtifact struct {
	Version   string `json:"version"`
	ReviewURL string `json:"review_url"`
}

// External reports whether the agent runs outside SURYA's orchestrator.
func (a AgentSpec) External() bool { return a.Runtime == "external" }

// Missing lists the registration fields the record lacks; none means the agent is registered.
// Agent files released before registration existed lack them all.
func (a AgentSpec) Missing() []string {
	out := []string{}
	for _, f := range []struct {
		name string
		ok   bool
	}{
		{"purpose", strings.TrimSpace(a.Purpose) != ""},
		{"owner", a.Owner != nil},
		{"budget", a.Budget != nil},
		{"limits", a.Limits != nil},
		{"artifact", a.Artifact != nil || !a.External()},
	} {
		if !f.ok {
			out = append(out, f.name)
		}
	}
	return out
}

// CheckRegistration requires a complete registration record from every agent of the pack. New
// bundles must pass it; LoadPack does not, so that a bundle stored earlier can still be opened,
// promoted and rolled back to.
func (p *Pack) CheckRegistration() error {
	names := make([]string, 0, len(p.Agents))
	for n := range p.Agents {
		names = append(names, n)
	}
	slices.Sort(names)
	for _, n := range names {
		a := p.Agents[n]
		if m := a.Missing(); len(m) > 0 {
			return fmt.Errorf("%w: agent %q is not registered: missing %s", ErrInvalidPack, n, strings.Join(m, ", "))
		}
		if a.Budget.PerRunLimitMicroUSD > a.Budget.MonthlyLimitMicroUSD {
			return fmt.Errorf("%w: agent %q: the budget per run is higher than the monthly budget", ErrInvalidPack, n)
		}
	}
	return nil
}
