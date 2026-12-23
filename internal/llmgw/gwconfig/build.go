package gwconfig

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"fmt"
	"log/slog"
	"net/http"
	"strings"
	"time"

	suryav1 "github.com/NagaRameshKB/surya/gen/go/surya/v1"
	"github.com/NagaRameshKB/surya/internal/authz"
	"github.com/NagaRameshKB/surya/internal/envmgr"
	"github.com/NagaRameshKB/surya/internal/httpx"
	"github.com/NagaRameshKB/surya/internal/llmgw"
	"github.com/NagaRameshKB/surya/internal/llmgw/budget"
	"github.com/NagaRameshKB/surya/internal/llmgw/cache"
	"github.com/NagaRameshKB/surya/internal/llmgw/httpapi"
	"github.com/NagaRameshKB/surya/internal/llmgw/router"
	"github.com/NagaRameshKB/surya/internal/registry/agents"
	"github.com/NagaRameshKB/surya/internal/registry/prompts"
	"github.com/NagaRameshKB/surya/internal/registry/signing"
	"github.com/NagaRameshKB/surya/internal/runs"
	"github.com/NagaRameshKB/surya/internal/tenancy"
	"github.com/NagaRameshKB/surya/internal/tlspolicy"
	"github.com/NagaRameshKB/surya/policy"
)

// Deps are the process-level resources Build needs.
type Deps struct {
	DB     tenancy.Beginner                // pool connected as surya_app
	Authn  func(http.Handler) http.Handler // authn.(*Verifier).Middleware
	Getenv func(string) string             // secret lookup
	Halt   llmgw.Halter                    // kill switch (M4, required): *killswitch.State
	Gov    llmgw.Governor                  // supervisory governor (M4, required): *governor.Bus
	Log    *slog.Logger
	HTTP   *http.Client // provider client; nil = default with timeout
	// TLSMode is the process's TLS policy for model links with their own tls block. Empty
	// parses cfg.PostQuantumTLS (surya-agentgw passes its own, which governs that process).
	TLSMode tlspolicy.Mode
}

// PolicyVersion is the SHA-256 of the embedded authorization policy; it is part of every
// cache partition, so a policy change can never be answered from a stale cache.
func PolicyVersion() string {
	s := sha256.Sum256([]byte(policy.AuthzRego))
	return hex.EncodeToString(s[:])
}

var tiers = map[string]suryav1.ModelTier{
	"small": suryav1.ModelTier_MODEL_TIER_SMALL, "mid": suryav1.ModelTier_MODEL_TIER_MID,
	"frontier": suryav1.ModelTier_MODEL_TIER_FRONTIER,
}

// thinkingAlways marks an Anthropic model that cannot turn thinking off.
const thinkingAlways = "always"

func provider(m Model, getenv func(string) string, hc *http.Client) (llmgw.Provider, error) {
	key := ""
	if m.APIKeyEnv != "" {
		if key = getenv(m.APIKeyEnv); key == "" {
			return nil, fmt.Errorf("gwconfig: %s is not set for model %q", m.APIKeyEnv, m.Name)
		}
	}
	switch m.Provider {
	case "openai_compatible":
		c := llmgw.NewOpenAICompat(m.BaseURL, key)
		if hc != nil {
			c.HTTP = hc
		}
		c.MaxCompletionTokens = m.MaxTokensField == "max_completion_tokens"
		c.Effort, c.Signatures = m.Effort, m.ToolCallSignatures
		return c, nil
	case "anthropic":
		a := llmgw.NewAnthropic(m.BaseURL, key, m.Effort, hc)
		a.ThinkingAlways = m.Thinking == thinkingAlways
		return a, nil
	}
	return nil, fmt.Errorf("gwconfig: unknown provider %q", m.Provider)
}

// modelClient returns the HTTP client for one model: its own transport when the model has a
// tls block (internal CA, optional client certificate), else the shared client.
func modelClient(m Model, mode tlspolicy.Mode, shared *http.Client) (*http.Client, error) {
	if m.TLS == nil {
		return shared, nil
	}
	if !strings.HasPrefix(m.BaseURL, "https://") {
		return nil, fmt.Errorf("gwconfig: model %q has a tls block but base_url is not https://", m.Name)
	}
	t, err := mode.LinkTransport(m.TLS.CAFile, m.TLS.CertFile, m.TLS.KeyFile)
	if err != nil {
		return nil, fmt.Errorf("gwconfig: model %q: %w", m.Name, err)
	}
	return &http.Client{Transport: t, Timeout: 10 * time.Minute}, nil
}

// Build wires the gateway and returns its HTTP handler.
func Build(ctx context.Context, cfg Config, d Deps) (http.Handler, error) {
	if d.Authn == nil {
		return nil, errors.New("gwconfig: DB, Authn and Getenv are required")
	}
	g, err := BuildGateway(ctx, cfg, d)
	if err != nil {
		return nil, err
	}
	api := httpapi.New(g, d.Authn, d.Log, httpapi.WithRuns(&runs.Store{DB: d.DB}))
	// Ready once the halt plane has synced, until shutdown starts (draining).
	synced, _ := d.Halt.(interface{ Synced() bool })
	mux := http.NewServeMux()
	mux.Handle("GET /readyz", httpx.Harden(httpx.Ready(func() bool {
		return ctx.Err() == nil && synced != nil && synced.Synced()
	})))
	mux.Handle("/", api)
	return mux, nil
}

// BuildGateway assembles the governed gateway without its HTTP API (the orchestrator worker
// embeds it so agent runs take the same path as API callers).
func BuildGateway(ctx context.Context, cfg Config, d Deps) (*llmgw.Gateway, error) {
	if d.DB == nil || d.Getenv == nil {
		return nil, errors.New("gwconfig: DB, Authn and Getenv are required")
	}
	if d.Halt == nil || d.Gov == nil {
		return nil, errors.New("gwconfig: the kill switch and governor are required (fail closed)")
	}
	az, err := authz.New(ctx)
	if err != nil {
		return nil, err
	}
	profiles := &envmgr.Profiles{DB: d.DB}
	az.Profiles = profiles.Profile // Rule 26 policy profiles (M6)
	az.Kinds = profiles.Kind       // env_kind from stored state, never the token alone
	kek, err := key32(d.Getenv, cfg.KEKEnv, cfg.Development)
	if err != nil {
		return nil, err
	}
	ck, err := key32(d.Getenv, cfg.CacheKeyEnv, cfg.Development)
	if err != nil {
		return nil, err
	}
	g := &llmgw.Gateway{
		Authz: az, Audit: llmgw.PGAuditor{DB: d.DB}, Budget: &budget.Ledger{DB: d.DB},
		Router: &router.Router{}, Models: map[string]llmgw.ModelEntry{},
		Failover: &llmgw.Failover{Halt: d.Halt}, Runs: &runs.Store{DB: d.DB}, Governor: d.Gov, Log: d.Log, CacheSecret: ck,
		Scope:            cache.Scope{CommitSHA: cfg.CommitSHA, PolicyVersion: PolicyVersion()},
		DefaultMaxTokens: 1024, MaxTokensCap: cfg.Router.MaxTokensCap, SLAms: cfg.Router.LatencySLAms,
	}
	keys, err := signing.Parser{AllowDevelopment: cfg.Development}.Keyring(cfg.PromptKeys)
	if err != nil {
		return nil, err
	}
	// The release key signs prompts, agent records and logins alike; without it no agent verifies.
	az.Agents = (&agents.Resolver{Registry: &agents.Registry{DB: d.DB, Keys: keys}, Setting: profiles.Registration}).Lookup
	if len(cfg.PromptKeys) > 0 {
		g.Prompts = &prompts.Registry{DB: d.DB, Keys: keys}
	}
	if g.MaxTokensCap == 0 {
		g.MaxTokensCap = 16000
	}
	g.DefaultMaxTokens = min(g.DefaultMaxTokens, g.MaxTokensCap)
	mode := d.TLSMode
	if mode == "" {
		if mode, err = tlspolicy.Parse(cfg.PostQuantumTLS); err != nil {
			return nil, err
		}
	}
	for _, m := range cfg.Models {
		hc, err := modelClient(m, mode, d.HTTP)
		if err != nil {
			return nil, err
		}
		p, err := provider(m, d.Getenv, hc)
		if err != nil {
			return nil, err
		}
		if m.Embedding {
			if m.Name == cfg.Cache.Embedder {
				oc, ok := p.(*llmgw.OpenAICompat)
				if !ok {
					return nil, errors.New("gwconfig: embedder must be openai_compatible")
				}
				g.Embedder = llmgw.EmbeddingModel{Client: oc, Model: m.UpstreamModel, Dims: cache.Dims}
			}
			continue
		}
		rm := router.Model{
			Name: m.Name, Tier: tiers[m.Tier], Hardened: m.InjectionHardened,
			InPerMTok: m.InPerMTok, OutPerMTok: m.OutPerMTok, ContextWindow: m.ContextWindow, P50LatencyMS: m.P50LatencyMS,
			NoForcedTool: m.Thinking == thinkingAlways,
		}
		g.Router.Models = append(g.Router.Models, rm)
		g.Models[m.Name] = llmgw.ModelEntry{Model: rm, Upstream: m.UpstreamModel, Provider: p}
	}
	if cfg.Cache.Enabled {
		st := &cache.Store{
			DB: d.DB, KEK: cache.KEK{ID: "env:" + strings.ToLower(cfg.KEKEnv), Key: kek},
			TTL: time.Duration(cfg.Cache.TTLSeconds) * time.Second, Threshold: cfg.Cache.SemanticThreshold,
		}
		if st.Threshold == 0 {
			st.Threshold = 0.97
		}
		g.Cache = st
	}
	return g, nil
}

// Server returns an http.Server with conservative timeouts for handler h.
func Server(addr string, h http.Handler, mode tlspolicy.Mode) *http.Server {
	return &http.Server{
		Addr: addr, Handler: h, ReadHeaderTimeout: 10 * time.Second, ReadTimeout: 30 * time.Second,
		WriteTimeout: 10 * time.Minute, IdleTimeout: 2 * time.Minute, MaxHeaderBytes: 64 << 10,
		TLSConfig: mode.Apply(nil), // TLS 1.3 only; used when a tls block is configured
	}
}
