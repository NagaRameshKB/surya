package console

import (
	"context"
	"net/http"
	"time"

	"github.com/jackc/pgx/v5"

	"github.com/NagaRameshKB/surya/internal/httpx"
	"github.com/NagaRameshKB/surya/internal/tenancy"
)

// Tool is a signed registry entry as the Governance Studio shows it. Risk fields are
// read-only here: they change only through a signed release from Git (Rule 5).
type Tool struct {
	Name         string `json:"name"`
	Server       string `json:"server"` // logical server; upstream URLs stay out of the console
	AccessMode   string `json:"access_mode"`
	Destructive  bool   `json:"destructive"`
	RequiresHITL bool   `json:"requires_hitl"`
	Status       string `json:"status"`
	KeyID        string `json:"key_id"`
	Digest       string `json:"digest"`
}

// Agent is one deployment of an agent at a commit.
type Agent struct {
	Agent        string    `json:"agent"`
	CommitSHA    string    `json:"commit_sha"`
	BundleDigest string    `json:"bundle_digest"`
	PromptSHA256 string    `json:"prompt_sha256"`
	DeployedAt   time.Time `json:"deployed_at"`
}

// Tools lists the environment's tool registry.
func (s *Service) Tools(ctx context.Context) ([]Tool, error) {
	if _, err := s.authorize(ctx, "agent.read"); err != nil {
		return nil, err
	}
	out := []Tool{}
	err := tenancy.WithTx(ctx, s.DB, func(tx pgx.Tx) error {
		rows, err := tx.Query(ctx, `SELECT name, split_part(name, '/', 1), access_mode, destructive, requires_hitl, status,
			key_id, digest FROM surya.tool_registry ORDER BY name`)
		if err != nil {
			return err
		}
		defer rows.Close()
		for rows.Next() {
			var t Tool
			if err := rows.Scan(&t.Name, &t.Server, &t.AccessMode, &t.Destructive, &t.RequiresHITL,
				&t.Status, &t.KeyID, &t.Digest); err != nil {
				return err
			}
			out = append(out, t)
		}
		return rows.Err()
	})
	return out, err
}

// Agents lists the environment's agent deployments, newest first.
func (s *Service) Agents(ctx context.Context) ([]Agent, error) {
	if _, err := s.authorize(ctx, "agent.read"); err != nil {
		return nil, err
	}
	out := []Agent{}
	err := tenancy.WithTx(ctx, s.DB, func(tx pgx.Tx) error {
		rows, err := tx.Query(ctx, `SELECT agent, commit_sha, bundle_digest, prompt_sha256, deployed_at
			FROM surya.agent_deployments ORDER BY deployed_at DESC, agent LIMIT 500`)
		if err != nil {
			return err
		}
		defer rows.Close()
		for rows.Next() {
			var a Agent
			if err := rows.Scan(&a.Agent, &a.CommitSHA, &a.BundleDigest, &a.PromptSHA256, &a.DeployedAt); err != nil {
				return err
			}
			out = append(out, a)
		}
		return rows.Err()
	})
	return out, err
}

func (s *Service) tools(w http.ResponseWriter, r *http.Request) error {
	list, err := s.Tools(r.Context())
	if err != nil {
		return err
	}
	httpx.WriteJSON(w, http.StatusOK, map[string]any{"tools": list})
	return nil
}

func (s *Service) agents(w http.ResponseWriter, r *http.Request) error {
	list, err := s.Agents(r.Context())
	if err != nil {
		return err
	}
	httpx.WriteJSON(w, http.StatusOK, map[string]any{"agents": list})
	return nil
}
