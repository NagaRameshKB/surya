package orchestrator

import (
	"bytes"
	"encoding/json"
	"fmt"
	"sort"
	"strings"

	"github.com/NagaRameshKB/surya/internal/audit"
)

// The orchestrator's own instructions travel as user-turn text after the agent's verified
// system prompt; untrusted content (goal from peers, tool output) is never placed in the
// system channel (invariant 10).

func planPrompt(goal string, tools []string) string {
	sort.Strings(tools)
	return "Task:\n" + goal + "\n\nAvailable tools: " + strings.Join(tools, ", ") +
		"\nReply with only a JSON object {\"steps\":[{\"tool\":\"<server>/<tool>\",\"arguments\":{...}}]," +
		"\"reasoning\":{\"summary\":\"why\",\"options\":[\"alternatives considered\"],\"confidence\":0.0}} " +
		fmt.Sprintf("with at most %d steps, using only the available tools. Use no tools if none are needed.", MaxSteps)
}

func draftPrompt(goal string) string {
	return "Task:\n" + goal + "\n\nAnswer the task using only the tool results that follow. Cite the evidence."
}

func questionsPrompt(draft string) string {
	return "Draft answer:\n" + draft + fmt.Sprintf("\n\nWrite at most %d short questions whose answers would "+
		"verify the factual claims of the draft. Reply with only a JSON array of strings.", MaxQuestions)
}

func revisePrompt(goal, draft string, qs, as []string) string {
	var b strings.Builder
	b.WriteString("Task:\n" + goal + "\n\nDraft answer:\n" + draft + "\n\nIndependent verification:\n")
	for i := range qs {
		fmt.Fprintf(&b, "Q%d: %s\nA%d: %s\n", i+1, qs[i], i+1, as[i])
	}
	b.WriteString("\nRevise the draft so that it agrees with the verification. Remove any claim the " +
		"verification does not support. Reply with the final answer only.")
	return b.String()
}

// jsonSpan returns the outermost {...} or [...] of s (models sometimes wrap JSON in prose).
func jsonSpan(s string, open, end byte) []byte {
	i, j := strings.IndexByte(s, open), strings.LastIndexByte(s, end)
	if i < 0 || j < i {
		return nil
	}
	return []byte(s[i : j+1])
}

// Reasoning is the planner's own account of its plan, for the trace inspector only. It is
// untrusted model output: it is redacted and bounded and never drives any decision.
type Reasoning struct {
	Summary    string   `json:"summary"`
	Options    []string `json:"options"`
	Confidence float64  `json:"confidence"`
}

// parsePlan validates untrusted planner output against the agent's pack bindings.
func parsePlan(out string, allowed []string) ([]Step, Reasoning, error) {
	var p struct {
		Steps []struct {
			Tool      string          `json:"tool"`
			Arguments json.RawMessage `json:"arguments"`
		} `json:"steps"`
		Reasoning Reasoning `json:"reasoning"`
	}
	dec := json.NewDecoder(bytes.NewReader(jsonSpan(out, '{', '}')))
	dec.DisallowUnknownFields()
	if err := dec.Decode(&p); err != nil {
		return nil, Reasoning{}, fmt.Errorf("%w: not the required JSON object", ErrInvalidPlan)
	}
	if len(p.Steps) > MaxSteps {
		return nil, Reasoning{}, fmt.Errorf("%w: %d steps exceed the limit of %d", ErrInvalidPlan, len(p.Steps), MaxSteps)
	}
	ok := map[string]bool{}
	for _, t := range allowed {
		ok[t] = true
	}
	steps := make([]Step, 0, len(p.Steps))
	for _, s := range p.Steps {
		if !ok[s.Tool] {
			return nil, Reasoning{}, fmt.Errorf("%w: tool %q is not bound to this agent", ErrInvalidPlan, s.Tool)
		}
		var args map[string]any
		if json.Unmarshal(s.Arguments, &args) != nil || args == nil {
			return nil, Reasoning{}, fmt.Errorf("%w: arguments of %q must be an object", ErrInvalidPlan, s.Tool)
		}
		canon, err := audit.Canonical(args)
		if err != nil {
			return nil, Reasoning{}, fmt.Errorf("%w: %v", ErrInvalidPlan, err)
		}
		steps = append(steps, Step{Tool: s.Tool, Arguments: json.RawMessage(canon)})
	}
	return steps, p.Reasoning, nil
}

// parseQuestions keeps at most MaxQuestions non-empty questions; garbage yields none.
func parseQuestions(out string) []string {
	var raw []string
	if json.Unmarshal(jsonSpan(out, '[', ']'), &raw) != nil {
		return nil
	}
	qs := []string{}
	for _, q := range raw {
		if q = strings.TrimSpace(q); q != "" && len(qs) < MaxQuestions {
			qs = append(qs, q)
		}
	}
	return qs
}
