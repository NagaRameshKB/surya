package console

import (
	"errors"
	"net/http"
	"sort"
	"strings"
	"unicode/utf8"

	"github.com/NagaRameshKB/surya/contracts"
	"github.com/NagaRameshKB/surya/internal/httpx"
	"github.com/NagaRameshKB/surya/internal/release/bundle"
	"github.com/NagaRameshKB/surya/internal/telemetry"
)

// MaxDraftBytes bounds a studio validation request.
const MaxDraftBytes = 2 << 20

// draftCommit stands in for the commit of a draft that is not in Git yet.
const draftCommit = "0000000000000000000000000000000000000000"

type validationError struct{ msgs []string }

func (v *validationError) Error() string { return strings.Join(v.msgs, "; ") }

// Draft is a pack being edited in the Governance Studio: path -> file text, as it will sit
// under the pack's directory, plus the repository's CODEOWNERS.
type Draft struct {
	PackPath string            `json:"pack_path"` // the pack's directory in the repository; "" = "."
	Files    map[string]string `json:"files"`
}

// DraftAgent and the tool list are what the studio shows back: the effective bindings and
// the declared risk that the signed release will carry.
type DraftAgent struct {
	Name  string                  `json:"name"`
	Tools []contracts.ToolBinding `json:"tools"`
}

// validate runs the release pipeline's own checks (schemas, cross-references, eval suites,
// CODEOWNERS) on a draft without storing, signing or deploying anything. Changing risk or
// routing in production still means a commit, a signed bundle and a promotion (Rule 5, 8).
func (s *Service) validate(w http.ResponseWriter, r *http.Request) error {
	if _, err := s.authorize(r.Context(), "agent.read"); err != nil {
		return err
	}
	var d Draft
	if err := httpx.DecodeJSON(w, r, MaxDraftBytes, &d); err != nil || len(d.Files) == 0 {
		return ErrInvalid
	}
	files := make(map[string][]byte, len(d.Files))
	for p, c := range d.Files {
		files[p] = []byte(c)
	}
	if d.PackPath == "" {
		d.PackPath = "."
	}
	b, err := bundle.New(1, "studio/draft", draftCommit, d.PackPath, files)
	if err == nil {
		var p *contracts.Pack
		if p, err = bundle.ValidateNew(b); err == nil {
			httpx.WriteJSON(w, http.StatusOK, summarize(p))
			return nil
		}
	}
	if !errors.Is(err, bundle.ErrInvalid) && !errors.Is(err, contracts.ErrInvalidPack) {
		return err
	}
	return &validationError{msgs: []string{cleanMsg(err.Error())}}
}

func summarize(p *contracts.Pack) map[string]any {
	agents := make([]DraftAgent, 0, len(p.Agents))
	for _, a := range p.Agents {
		agents = append(agents, DraftAgent{Name: a.Name, Tools: a.Tools})
	}
	sort.Slice(agents, func(i, j int) bool { return agents[i].Name < agents[j].Name })
	tools := make([]contracts.ToolSpec, 0, len(p.Tools))
	for _, t := range p.Tools {
		tools = append(tools, t)
	}
	sort.Slice(tools, func(i, j int) bool { return tools[i].Name < tools[j].Name })
	return map[string]any{
		"valid": true, "name": p.Name, "version": p.Version,
		"agents": agents, "tools": tools, "eval_cases": len(p.Evals),
	}
}

// cleanMsg keeps a validation message useful to the author but bounded and redacted.
func cleanMsg(m string) string {
	m = telemetry.Redact(m)
	if utf8.RuneCountInString(m) > 600 {
		m = string([]rune(m)[:600]) + "…"
	}
	return m
}
