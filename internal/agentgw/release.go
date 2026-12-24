package agentgw

import (
	"context"
	"errors"
	"fmt"
	"net/http"

	"github.com/NagaRameshKB/surya/internal/authz"
	"github.com/NagaRameshKB/surya/internal/registry/prompts"
	"github.com/NagaRameshKB/surya/internal/registry/signing"
	"github.com/NagaRameshKB/surya/internal/registry/tools"
	"github.com/NagaRameshKB/surya/internal/release"
	"github.com/NagaRameshKB/surya/internal/release/eval"
	"github.com/NagaRameshKB/surya/internal/release/github"
	"github.com/NagaRameshKB/surya/internal/runs"
	"github.com/NagaRameshKB/surya/internal/sentinel"
)

// buildRelease assembles the release pipeline when configured. The release key's seed comes
// from the environment; its public half must already be trusted in tool_keys (fail closed).
func buildRelease(ctx context.Context, cfg Config, d Deps, az *authz.Authorizer, keys signing.Keyring) (*release.Service, error) {
	rc := cfg.Release
	if rc == nil {
		return nil, nil
	}
	key, err := signing.Parser{AllowDevelopment: cfg.Development}.PrivateKey(d.Getenv(rc.SigningKeyEnv))
	if errors.Is(err, signing.ErrDevelopmentKey) {
		return nil, fmt.Errorf("agentgw: %s: %w", rc.SigningKeyEnv, err)
	}
	if err != nil {
		return nil, fmt.Errorf("agentgw: %s must hold a signing seed (base64 Ed25519, or ed25519+mldsa65:...)", rc.SigningKeyEnv)
	}
	actions := d.Actions
	if actions == nil {
		issuer := rc.GitHub.Issuer
		if issuer == "" {
			issuer = github.DefaultIssuer
		}
		if actions, err = github.NewVerifier(ctx, issuer, rc.GitHub.Audience); err != nil {
			return nil, err
		}
	}
	s := &release.Service{
		DB: d.DB, Authz: az, Tools: &tools.Registry{DB: d.DB, Keys: keys}, Prompts: &prompts.Registry{DB: d.DB, Keys: keys},
		Trusted: keys, KeyID: rc.KeyID, Key: key, Actions: actions, Getenv: d.Getenv,
	}
	if err := s.Check(); err != nil {
		return nil, fmt.Errorf("agentgw: %w", err)
	}
	return s, nil
}

// mountEval serves the eval API and registers the eval workflow when temporal is configured.
func mountEval(cfg Config, d Deps, az *authz.Authorizer, rel *release.Service, clientRuns *runs.Store, mux *http.ServeMux) {
	if d.Runs == nil {
		return
	}
	es := &eval.Service{Releases: rel, Authz: az, Temporal: d.Runs.C, Runs: clientRuns}
	es.Routes(mux, d.Authn, rel.Evals)
	if d.EvalWorker != nil {
		a := &eval.Activities{Releases: rel, Runs: clientRuns}
		if s := cfg.Sentinel; s != nil {
			a.Sentinel = sentinel.Sentinel{FlagAt: s.FlagAt, QuarantineAt: s.QuarantineAt}
		}
		d.EvalWorker(a)
	}
}
