package console

import (
	"cmp"
	"context"
	"errors"
	"net/http"
	"slices"
	"time"

	"github.com/jackc/pgx/v5"

	"github.com/NagaRameshKB/surya/contracts"
	"github.com/NagaRameshKB/surya/internal/httpx"
	"github.com/NagaRameshKB/surya/internal/registry/agents"
	"github.com/NagaRameshKB/surya/internal/tenancy"
)

// Agent record states.
const (
	agentRegistered   = "registered"
	agentUnregistered = "unregistered" // released before registration existed, or its record is incomplete
	agentRetired      = "retired"      // no longer in its pack
	agentUnverified   = "unverified"   // the stored record was edited: its content is not shown
)

// Agent is one agent of the environment with its registration record.
type Agent struct {
	Agent        string                   `json:"agent"`
	Status       string                   `json:"status"`
	Missing      []string                 `json:"missing,omitempty"` // fields an unregistered agent lacks
	Runtime      string                   `json:"runtime"`           // builtin | external
	Purpose      string                   `json:"purpose,omitempty"`
	Owner        *contracts.AgentOwner    `json:"owner,omitempty"`
	Tools        []contracts.ToolBinding  `json:"tools"`
	LocalTools   []string                 `json:"local_tools,omitempty"`
	Budget       *contracts.AgentBudget   `json:"budget,omitempty"`
	Limits       *contracts.AgentLimits   `json:"limits,omitempty"`
	Artifact     *contracts.AgentArtifact `json:"artifact,omitempty"`
	Pack         string                   `json:"pack,omitempty"`
	CommitSHA    string                   `json:"commit_sha,omitempty"`
	BundleDigest string                   `json:"bundle_digest,omitempty"`
	PromptSHA256 string                   `json:"prompt_sha256,omitempty"`
	DeployedAt   time.Time                `json:"deployed_at"`
	Review       *AgentReview             `json:"review,omitempty"` // registered agents in prod only
}

// Security review states of an agent in prod.
const (
	reviewOK      = "ok"
	reviewDue     = "due"     // ends within 30 days
	reviewExpired = "expired" // new runs are refused where registration is required
	reviewNone    = "none"    // likewise
)

// AgentReview is how the security review of an agent stands.
type AgentReview struct {
	State      string     `json:"state"`
	Reviewer   string     `json:"reviewer,omitempty"`
	ReviewedAt *time.Time `json:"reviewed_at,omitempty"`
	ExpiresAt  *time.Time `json:"expires_at,omitempty"`
}

// Agents lists the environment's agents by name: every registration record, and every agent
// deployed without one.
func (s *Service) Agents(ctx context.Context) ([]Agent, error) {
	p, err := s.authorize(ctx, "agent.read")
	if err != nil {
		return nil, err
	}
	records, err := s.Registry.List(ctx)
	if err != nil {
		return nil, err
	}
	out := make([]Agent, 0, len(records))
	at := map[string]int{}
	for _, r := range records {
		at[r.Name] = len(out)
		out = append(out, view(r))
	}
	err = tenancy.WithTx(ctx, s.DB, func(tx pgx.Tx) error {
		rows, err := tx.Query(ctx, `SELECT DISTINCT ON (agent) agent, commit_sha, bundle_digest, prompt_sha256,
			coalesce(pack_name, ''), deployed_at FROM surya.agent_deployments ORDER BY agent, deployed_at DESC, commit_sha`)
		if err != nil {
			return err
		}
		defer rows.Close()
		for rows.Next() {
			d := Agent{Status: agentUnregistered, Missing: contracts.AgentSpec{}.Missing(), Runtime: "builtin", Tools: []contracts.ToolBinding{}}
			if err := rows.Scan(&d.Agent, &d.CommitSHA, &d.BundleDigest, &d.PromptSHA256, &d.Pack, &d.DeployedAt); err != nil {
				return err
			}
			if i, ok := at[d.Agent]; ok {
				out[i].PromptSHA256 = d.PromptSHA256
			} else {
				out = append(out, d)
			}
		}
		if err := rows.Err(); err != nil || p.EnvKind != "prod" {
			return err
		}
		return s.addReviews(ctx, tx, out)
	})
	slices.SortFunc(out, func(a, b Agent) int { return cmp.Compare(a.Agent, b.Agent) })
	return out, err
}

// addReviews fills in the security review of every registered agent.
func (s *Service) addReviews(ctx context.Context, tx pgx.Tx, list []Agent) error {
	now := time.Now()
	for i, a := range list {
		if a.Status != agentRegistered {
			continue
		}
		r, err := s.Registry.ReviewTx(ctx, tx, a.Agent, a.BundleDigest)
		if errors.Is(err, agents.ErrNotFound) {
			list[i].Review = &AgentReview{State: reviewNone}
			continue
		} else if err != nil {
			return err
		}
		end := r.Expires()
		v := AgentReview{State: reviewOK, Reviewer: r.Reviewer, ReviewedAt: &r.ReviewedAt, ExpiresAt: &end}
		switch {
		case !r.Valid(now):
			v.State = reviewExpired
		case r.Due(now):
			v.State = reviewDue
		}
		list[i].Review = &v
	}
	return nil
}

func view(r agents.Agent) Agent {
	a := Agent{
		Agent: r.Name, Status: agentRegistered, Runtime: "builtin", Purpose: r.Purpose, Owner: r.Owner,
		Tools: r.Tools, LocalTools: r.LocalTools, Budget: r.Budget, Limits: r.Limits, Artifact: r.Artifact,
		Pack: r.Pack, CommitSHA: r.CommitSHA, BundleDigest: r.BundleDigest, DeployedAt: r.RegisteredAt,
	}
	if a.Tools == nil {
		a.Tools = []contracts.ToolBinding{}
	}
	if r.External() {
		a.Runtime = "external"
	}
	switch missing := r.Missing(); {
	case !r.Verified:
		a.Status, a.Runtime = agentUnverified, "unknown"
	case !r.Active:
		a.Status = agentRetired
	case len(missing) > 0:
		a.Status, a.Missing = agentUnregistered, missing
	}
	return a
}

func (s *Service) agents(w http.ResponseWriter, r *http.Request) error {
	list, err := s.Agents(r.Context())
	if err != nil {
		return err
	}
	httpx.WriteJSON(w, http.StatusOK, map[string]any{"agents": list})
	return nil
}
