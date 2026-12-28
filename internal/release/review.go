package release

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"slices"

	"github.com/jackc/pgx/v5"

	"github.com/NagaRameshKB/surya/contracts"
	"github.com/NagaRameshKB/surya/internal/envmgr"
	agentreg "github.com/NagaRameshKB/surya/internal/registry/agents"
	"github.com/NagaRameshKB/surya/internal/registry/tools"
	"github.com/NagaRameshKB/surya/internal/release/review"
	"github.com/NagaRameshKB/surya/internal/tenancy"
)

// Security review (docs/design/agent-registration.md, section 6). A production release waits for
// a security reviewer when it has an agent that nobody reviewed, or that changed in a way that
// takes a review. What was reviewed is the bundle each agent now runs from.

// AgentReview is what a security reviewer sees of one agent of a promotion.
type AgentReview struct {
	Agent   string           `json:"agent"`
	Needed  bool             `json:"needed"`
	Why     string           `json:"why,omitempty"` // first | expired | changed
	Changes []review.Change  `json:"changes"`       // against what runs now; empty for a first review
	Record  json.RawMessage  `json:"record"`        // the agent.v1 document to be released
	Prompt  string           `json:"prompt"`
	Tools   []ReviewTool     `json:"tools"`
	Last    *agentreg.Review `json:"last_review,omitempty"`

	operators []string
}

// ReviewTool is one tool of the agent and the hosts it may reach.
type ReviewTool struct {
	Name         string   `json:"name"`
	Description  string   `json:"description"`
	AccessMode   string   `json:"access_mode"`
	Destructive  bool     `json:"destructive"`
	RequiresHITL bool     `json:"requires_hitl"` // also when only this agent's record asks for it
	Hosts        []string `json:"hosts"`
	Shared       bool     `json:"shared"` // belongs to another pack
}

// reviews compares every agent of pack with what runs in env now. Only production is reviewed.
func (s *Service) reviews(ctx context.Context, tx pgx.Tx, env envmgr.Env, pack *openPack) ([]AgentReview, error) {
	if env.Kind != "prod" {
		return nil, nil
	}
	reg := s.registry()
	records, err := reg.ListTx(ctx, tx)
	if err != nil {
		return nil, err
	}
	live := map[string]agentreg.Agent{}
	for _, a := range records {
		if a.Verified && a.Active {
			live[a.Name] = a
		}
	}
	own, err := parseTools(pack.Pack)
	if err != nil {
		return nil, err
	}
	out := []AgentReview{}
	for _, name := range sortedKeys(pack.Agents) {
		r, err := s.describe(ctx, tx, pack, name, own)
		if err != nil {
			return nil, err
		}
		if now, ok := live[name]; ok {
			// Whoever operates the agent today is no outsider because this release drops them.
			r.operators = append(r.operators, operators(now.AgentSpec)...)
			if err := s.compare(ctx, tx, reg, now, version(pack.Pack, name, own), &r); err != nil {
				return nil, err
			}
		}
		out = append(out, r)
	}
	return out, nil
}

// describe is agent name of pack before anything is known of an earlier review.
func (s *Service) describe(ctx context.Context, tx pgx.Tx, pack *openPack, name string, own map[string]tools.Tool) (AgentReview, error) {
	spec := pack.Agents[name]
	list, err := s.reviewTools(ctx, tx, spec, own)
	return AgentReview{
		Agent: name, Needed: true, Why: "first", Changes: []review.Change{}, Record: pack.AgentDocs[name],
		Prompt: pack.Prompts[name], Tools: list, operators: operators(spec),
	}, err
}

// compare fills r from the release now, which runs in the environment.
func (s *Service) compare(ctx context.Context, tx pgx.Tx, reg *agentreg.Registry, now agentreg.Agent, next review.Version, r *AgentReview) error {
	old, err := s.open(ctx, tx, now.BundleDigest)
	if errors.Is(err, ErrVerify) || errors.Is(err, ErrNotFound) || (err == nil && old.AgentDocs[r.Agent] == nil) {
		return nil // nothing trustworthy to compare with: a first review
	} else if err != nil {
		return err
	}
	parsed, err := parseTools(old.Pack)
	if err != nil {
		return err
	}
	if r.Changes, err = review.Compare(version(old.Pack, r.Agent, parsed), next); err != nil {
		return err
	}
	last, err := reg.ReviewTx(ctx, tx, r.Agent, now.BundleDigest)
	switch {
	case errors.Is(err, agentreg.ErrNotFound):
		return nil
	case err != nil:
		return err
	}
	r.Last = &last
	switch {
	case !last.Valid(s.now()):
		r.Why = "expired"
	case review.Needed(r.Changes):
		r.Why = "changed"
	default:
		r.Needed, r.Why = false, ""
	}
	return nil
}

func operators(a contracts.AgentSpec) []string {
	if a.Owner == nil {
		return nil
	}
	return slices.Clone(a.Owner.Operators)
}

func parseTools(p *contracts.Pack) (map[string]tools.Tool, error) {
	out := map[string]tools.Tool{}
	for name, doc := range p.ToolDocs {
		t, err := tools.Parse(doc)
		if err != nil {
			return nil, err
		}
		out[name] = t
	}
	return out, nil
}

func version(p *contracts.Pack, agent string, own map[string]tools.Tool) review.Version {
	return review.Version{Doc: p.AgentDocs[agent], Prompt: p.Prompts[agent], Tools: own, Requires: p.Requires}
}

// reviewTools describes the tools of spec; another pack's tool is read from the environment.
func (s *Service) reviewTools(ctx context.Context, tx pgx.Tx, spec contracts.AgentSpec, own map[string]tools.Tool) ([]ReviewTool, error) {
	out := []ReviewTool{}
	for _, b := range spec.Tools {
		t, mine := own[b.Tool]
		if !mine {
			var err error
			if t, err = s.Tools.LookupTx(ctx, tx, b.Tool); errors.Is(err, tools.ErrNotFound) || errors.Is(err, tools.ErrQuarantined) {
				t = tools.Tool{Name: b.Tool, Description: "not released in this environment", AccessMode: "unknown"}
			} else if err != nil {
				return nil, err
			}
		}
		hosts := slices.Clone(t.EgressAllow)
		if t.ServerURL != "" {
			hosts = append([]string{t.ServerURL}, hosts...)
		}
		out = append(out, ReviewTool{
			Name: b.Tool, Description: t.Description, AccessMode: t.AccessMode, Destructive: t.Destructive,
			RequiresHITL: t.Gated() || b.ForceHITL, Hosts: hosts, Shared: !mine,
		})
	}
	return out, nil
}

// needed names the agents that wait for a review.
func needed(rs []AgentReview) []string {
	out := []string{}
	for _, r := range rs {
		if r.Needed {
			out = append(out, r.Agent)
		}
	}
	return out
}

// recordReviews stores the review behind each agent that pr released: this one, or the one the
// agent already had.
func (s *Service) recordReviews(ctx context.Context, tx pgx.Tx, pr *Promotion, rs []AgentReview) error {
	reg := s.registry()
	for _, r := range rs {
		rec := agentreg.Review{
			Agent: r.Agent, BundleDigest: pr.Digest, Outcome: agentreg.ReviewApproved, Reviewer: pr.reviewerOf(r.Agent), ReviewedAt: s.now(),
		}
		if !r.Needed {
			rec.Outcome, rec.Reviewer, rec.ReviewedAt = agentreg.ReviewCarried, r.Last.Reviewer, r.Last.ReviewedAt
		} else if rec.Reviewer == "" {
			return fmt.Errorf("%w: nobody reviewed %s", ErrGate, r.Agent) // waits() holds such a promotion back
		}
		if _, err := reg.RecordReviewTx(ctx, tx, rec, s.KeyID, s.Key); err != nil {
			return err
		}
	}
	return nil
}

// ReviewPage is everything a security reviewer needs to decide on one promotion.
type ReviewPage struct {
	Promotion Promotion     `json:"promotion"`
	Agents    []AgentReview `json:"agents"`
	Eval      *EvalRun      `json:"evaluation,omitempty"`
}

// Review returns the review page of a promotion into the caller's environment.
func (s *Service) Review(ctx context.Context, id string) (ReviewPage, error) {
	if _, err := s.authorize(ctx, "release.review", ""); err != nil {
		return ReviewPage{}, err
	}
	var page ReviewPage
	err := s.inEnv(ctx, func(tx pgx.Tx, env envmgr.Env) error {
		var err error
		if page.Promotion, err = loadPromotion(ctx, tx, id); err != nil {
			return err
		}
		pack, err := s.open(ctx, tx, page.Promotion.Digest)
		if err != nil {
			return err
		}
		if page.Agents, err = s.reviews(ctx, tx, env, pack); err != nil || page.Promotion.EvalRunID == "" {
			return err
		}
		src, err := envmgr.GetTx(ctx, tx, page.Promotion.Source)
		if err != nil {
			return err
		}
		page.Eval, err = s.evalRun(ctx, src, page.Promotion.EvalRunID)
		return err
	})
	return page, err
}

// evalRun reads one evaluation in the scope of the environment it ran in.
func (s *Service) evalRun(ctx context.Context, src envmgr.Env, id string) (*EvalRun, error) {
	sctx, err := tenancy.InEnvironment(ctx, src.ID, src.Kind)
	if err != nil {
		return nil, err
	}
	var r EvalRun
	err = tenancy.WithTx(sctx, s.DB, func(tx pgx.Tx) error {
		var err error
		r, err = scanEval(tx.QueryRow(sctx, selectEval+` WHERE id = $1`, id))
		return err
	})
	return &r, err
}
