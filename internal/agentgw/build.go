package agentgw

import (
	"context"
	"crypto/ed25519"
	"encoding/base64"
	"errors"
	"fmt"
	"log/slog"
	"net/http"
	"time"

	"github.com/NagaRameshKB/surya/internal/a2agw"
	"github.com/NagaRameshKB/surya/internal/audit"
	"github.com/NagaRameshKB/surya/internal/authz"
	"github.com/NagaRameshKB/surya/internal/httpx"
	"github.com/NagaRameshKB/surya/internal/mcpgw"
	"github.com/NagaRameshKB/surya/internal/orchestrator"
	"github.com/NagaRameshKB/surya/internal/orchestrator/hitl"
	"github.com/NagaRameshKB/surya/internal/registry/signing"
	"github.com/NagaRameshKB/surya/internal/registry/tools"
	"github.com/NagaRameshKB/surya/internal/secrets"
	"github.com/NagaRameshKB/surya/internal/tenancy"
)

// Deps are the process-level dependencies.
type Deps struct {
	DB       tenancy.Beginner
	Authn    func(http.Handler) http.Handler
	Getenv   func(string) string
	Log      *slog.Logger
	Upstream *http.Client                   // MCP upstream client; nil = default with timeout
	Runs     *orchestrator.Runs             // nil when temporal is not configured
	LLM      orchestrator.LLM               // worker's embedded LLM gateway (nil without temporal)
	Worker   func(*orchestrator.Activities) // registers activities on the worker, if any
}

// Built is the assembled service.
type Built struct {
	Handler http.Handler
	MCP     *mcpgw.Gateway
	HITL    *hitl.Store
	A2A     *a2agw.Server
}

// Build wires the services. A2A needs temporal (enforced by the schema and here).
func Build(ctx context.Context, cfg Config, d Deps) (*Built, error) {
	if d.DB == nil || d.Authn == nil || d.Getenv == nil {
		return nil, errors.New("agentgw: DB, Authn and Getenv are required")
	}
	if d.Log == nil {
		d.Log = slog.Default()
	}
	az, err := authz.New(ctx)
	if err != nil {
		return nil, err
	}
	keys, err := signing.ParseKeyring(cfg.ToolKeys)
	if err != nil {
		return nil, err
	}
	rec := audit.Recorder{DB: d.DB}
	b := &Built{HITL: &hitl.Store{DB: d.DB, Authz: az, TTL: time.Duration(cfg.HITLTTLSeconds) * time.Second}}
	backends := map[string]string{}
	for _, s := range cfg.MCPServers {
		backends[s.Name] = s.Credential
	}
	up := d.Upstream
	if up == nil {
		up = &http.Client{Timeout: 60 * time.Second}
	}
	b.MCP = &mcpgw.Gateway{
		Registry: &tools.Registry{DB: d.DB, Keys: keys}, Authz: az, Approvals: b.HITL,
		Leases: secrets.NewBroker(d.DB), Audit: rec, Upstream: mcpgw.NewUpstream(up), Backends: backends,
		CallTimeout: time.Duration(cfg.CallTimeoutSeconds) * time.Second, Log: d.Log,
	}
	mux := http.NewServeMux()
	mux.HandleFunc("GET /healthz", func(w http.ResponseWriter, _ *http.Request) { _, _ = w.Write([]byte("ok\n")) })
	mux.Handle("POST /mcp/{server}", d.Authn(b.MCP))
	b.HITL.Routes(mux, d.Authn)
	if d.Runs != nil {
		b.HITL.OnDecision = d.Runs.Signal
		if d.Worker != nil {
			d.Worker(&orchestrator.Activities{LLM: d.LLM, Tools: mcpgw.LocalClient{GW: b.MCP}, Audit: rec, DB: d.DB})
		}
	}
	if cfg.A2A != nil {
		if d.Runs == nil {
			return nil, errors.New("agentgw: a2a requires temporal")
		}
		if b.A2A, err = buildA2A(cfg, d, az, rec); err != nil {
			return nil, err
		}
		b.A2A.Routes(mux, d.Authn)
	}
	b.Handler = httpx.Harden(httpx.LogRequests(mux, d.Log))
	return b, nil
}

func buildA2A(cfg Config, d Deps, az *authz.Authorizer, rec audit.Recorder) (*a2agw.Server, error) {
	a := cfg.A2A
	seed, err := base64.StdEncoding.DecodeString(d.Getenv(a.CardKeyEnv))
	if err != nil || len(seed) != ed25519.SeedSize {
		return nil, fmt.Errorf("agentgw: %s must hold a base64 Ed25519 seed", a.CardKeyEnv)
	}
	cc := a2agw.CardConfig{
		Name: a.Card.Name, Description: a.Card.Description, Version: a.Card.Version,
		URL: a.Card.URL, Organization: a.Card.Organization, OrgURL: a.Card.OrgURL, OIDCIssuer: cfg.OIDC.Issuer,
	}
	for _, s := range a.Card.Skills {
		cc.Skills = append(cc.Skills, a2agw.Skill{ID: s.ID, Name: s.Name, Description: s.Description, Tags: s.Tags})
	}
	card, err := a2agw.BuildCard(cc, a.CardKID, ed25519.NewKeyFromSeed(seed))
	if err != nil {
		return nil, err
	}
	return &a2agw.Server{
		DB: d.DB, Authz: az, Audit: rec, Runs: d.Runs, Agent: a.Agent,
		AllowedTools: a.AllowedTools, Card: card, Log: d.Log,
	}, nil
}
