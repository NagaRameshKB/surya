package agentgw

import (
	"context"
	"crypto/ed25519"
	"encoding/base64"
	"errors"
	"fmt"
	"io/fs"
	"log/slog"
	"net/http"
	"time"

	"github.com/NagaRameshKB/surya/internal/a2agw"
	"github.com/NagaRameshKB/surya/internal/audit"
	"github.com/NagaRameshKB/surya/internal/authz"
	"github.com/NagaRameshKB/surya/internal/console"
	"github.com/NagaRameshKB/surya/internal/devmode"
	"github.com/NagaRameshKB/surya/internal/envmgr"
	"github.com/NagaRameshKB/surya/internal/httpx"
	"github.com/NagaRameshKB/surya/internal/killswitch"
	"github.com/NagaRameshKB/surya/internal/killswitch/plane"
	"github.com/NagaRameshKB/surya/internal/mcpgw"
	"github.com/NagaRameshKB/surya/internal/orchestrator"
	"github.com/NagaRameshKB/surya/internal/orchestrator/hitl"
	"github.com/NagaRameshKB/surya/internal/registry/agents"
	"github.com/NagaRameshKB/surya/internal/registry/signing"
	"github.com/NagaRameshKB/surya/internal/registry/tools"
	"github.com/NagaRameshKB/surya/internal/release"
	"github.com/NagaRameshKB/surya/internal/release/eval"
	"github.com/NagaRameshKB/surya/internal/runs"
	"github.com/NagaRameshKB/surya/internal/secrets"
	"github.com/NagaRameshKB/surya/internal/sentinel"
	"github.com/NagaRameshKB/surya/internal/sentinel/baseline"
	"github.com/NagaRameshKB/surya/internal/telemetry"
	"github.com/NagaRameshKB/surya/internal/tenancy"
)

// Deps are the process-level dependencies.
type Deps struct {
	DB       tenancy.Beginner
	Authn    func(http.Handler) http.Handler
	Verify   func(ctx context.Context, raw string) (tenancy.Principal, error) // a launcher's token; nil: no launches by a person
	Getenv   func(string) string
	Log      *slog.Logger
	Upstream *http.Client                   // MCP upstream client; nil = default with timeout
	Runs     *orchestrator.Runs             // nil when temporal is not configured
	LLM      orchestrator.LLM               // worker's embedded LLM gateway (nil without temporal)
	Worker   func(*orchestrator.Activities) // registers activities on the worker, if any
	Plane    *plane.Plane                   // kill switch + governor runtime (M4, required)
	Prompts  orchestrator.PromptLoader      // verified prompts for the Tier-B pin check (with temporal)
	// M5: registers the eval workflow's activities on the worker; Actions overrides the
	// GitHub Actions OIDC verifier (tests), otherwise built by discovery from the config.
	EvalWorker func(*eval.Activities)
	Actions    release.TokenVerifier
	// M6: the built web console (web.Dist()); served at /console/ when console is configured.
	ConsoleUI fs.FS
}

// Built is the assembled service.
type Built struct {
	Handler http.Handler
	MCP     *mcpgw.Gateway
	HITL    *hitl.Store
	Runs    *runs.Store // client runs (OSS-03 G1)
	A2A     *a2agw.Server
	Halts   *killswitch.Controller
	Release *release.Service // nil unless configured (M5)
	Console *console.Service
	Traces  *telemetry.Recorder
	OTLP    *telemetry.OTLP // nil unless otel is configured (M6)
}

// Build wires the services. A2A needs temporal (enforced by the schema and here).
func Build(ctx context.Context, cfg Config, d Deps) (*Built, error) {
	if d.DB == nil || d.Authn == nil || d.Getenv == nil || d.Plane == nil {
		return nil, errors.New("agentgw: DB, Authn, Getenv and the supervision plane are required")
	}
	if d.Log == nil {
		d.Log = slog.Default()
	}
	az, err := authz.New(ctx)
	if err != nil {
		return nil, err
	}
	profiles := &envmgr.Profiles{DB: d.DB}
	az.Profiles = profiles.Profile // Rule 26 policy profiles (M6)
	az.Kinds = profiles.Kind       // env_kind from stored state, never the token alone
	keys, err := signing.Parser{AllowDevelopment: cfg.Development}.Keyring(cfg.ToolKeys)
	if err != nil {
		return nil, err
	}
	agentReg := &agents.Registry{DB: d.DB, Keys: keys}
	resolver := &agents.Resolver{Registry: agentReg, Setting: profiles.Registration}
	az.Agents = resolver.Lookup
	rec := audit.Recorder{DB: d.DB}
	b := &Built{HITL: &hitl.Store{DB: d.DB, Authz: az, TTL: time.Duration(cfg.HITLTTLSeconds) * time.Second, Operators: agentReg.Operators}}
	b.Traces, b.OTLP = buildTraces(ctx, cfg, d)
	backends, protocols, urls := map[string]string{}, map[string]string{}, map[string]string{}
	for _, s := range cfg.MCPServers {
		backends[s.Name], protocols[s.Name], urls[s.Name] = s.Credential, s.Protocol, s.URL
	}
	up := d.Upstream
	if up == nil {
		up = &http.Client{Timeout: 60 * time.Second}
	}
	reg := &tools.Registry{DB: d.DB, Keys: keys}
	key, err := kek(cfg, d.Getenv)
	if err != nil {
		return nil, err
	}
	broker := secrets.NewBroker(d.DB)
	if broker.Sealer, err = secrets.NewSealer(key); err != nil {
		return nil, err
	}
	bindSecrets(cfg, broker, profiles, secretsClient)
	go broker.RunReaper(ctx, reaperInterval(cfg), func(err error) { d.Log.Error("secret lease reaper", "err", err.Error()) })
	b.Runs = &runs.Store{DB: d.DB, Authz: az, Halt: d.Plane.State, Governor: d.Plane.Bus, Verify: d.Verify}
	b.MCP = &mcpgw.Gateway{
		Registry: reg, Authz: az, Approvals: b.HITL, Runs: b.Runs,
		Leases: broker, Audit: rec, Upstream: mcpgw.NewUpstream(up), Backends: backends, Protocols: protocols,
		URLs: urls, Endpoints: profiles,
		CallTimeout: time.Duration(cfg.CallTimeoutSeconds) * time.Second, Log: d.Log,
		Halt: d.Plane.State, Governor: d.Plane.Bus,
	}
	if te := cfg.TokenExchange; te != nil { // outbound A2A to a2a/<peer> tools (M5)
		b.MCP.Delegation = &mcpgw.Delegator{TokenEndpoint: te.Endpoint, SubjectTokenFile: te.SubjectTokenFile, Client: up}
	}
	if b.Halts, err = startHalts(ctx, cfg, d, az, rec, broker, b.Runs, key); err != nil {
		return nil, err
	}
	mux := http.NewServeMux()
	b.Halts.Routes(mux, d.Authn, d.Plane.State)
	mux.HandleFunc("GET /healthz", func(w http.ResponseWriter, _ *http.Request) { _, _ = w.Write([]byte("ok\n")) })
	// Ready once the halt plane has synced, until shutdown starts (draining).
	mux.HandleFunc("GET /readyz", httpx.Ready(func() bool { return ctx.Err() == nil && d.Plane.State.Synced() }))
	mux.Handle("POST /mcp/{server}", d.Authn(b.MCP))
	b.HITL.Routes(mux, d.Authn)
	b.Runs.Routes(mux, d.Authn)
	(&envmgr.Manager{DB: d.DB, Authz: az, BackendAllowed: grantsOf(cfg).check}).Routes(mux, d.Authn)
	b.Console = &console.Service{
		DB: d.DB, Authz: az, Registry: agentReg,
		Issuer: cfg.OIDC.Issuer, Development: cfg.Development, Releases: cfg.Release != nil, Done: ctx.Done(),
	}
	if c := cfg.Console; c != nil {
		b.Console.Static, b.Console.ClientID, b.Console.MaxStreams = d.ConsoleUI, c.ClientID, c.MaxStreamsPerUser
		b.Console.Scopes = c.Scopes
	}
	// Stream limits count across replicas (docs/design/horizontal-scale.md, section 5).
	if b.Console.Slots, err = console.NewNATSSlots(ctx, d.Plane.NC, key, cfg.Killswitch.Replicas, 0); err != nil {
		return nil, fmt.Errorf("agentgw: %w", err)
	}
	b.Console.Routes(mux, d.Authn)
	if b.Release, err = buildRelease(ctx, cfg, d, az, keys); err != nil {
		return nil, err
	}
	if b.Release != nil {
		b.Release.Routes(mux, d.Authn)
		(&agents.Budgets{Registry: agentReg, Authz: az}).Routes(mux, d.Authn)
		(&agents.Logins{Registry: agentReg, Authz: az, Issuer: cfg.OIDC.Issuer, KeyID: b.Release.KeyID, Key: b.Release.Key}).Routes(mux, d.Authn)
		mountEval(cfg, d, az, b.Release, b.Runs, mux)
	}
	if d.Runs != nil {
		b.HITL.OnDecision = d.Runs.Signal
		if d.Worker != nil {
			if d.Prompts == nil {
				return nil, errors.New("agentgw: the worker needs the prompt registry for the Tier-B pin check")
			}
			a := &orchestrator.Activities{
				LLM: d.LLM, Tools: mcpgw.LocalClient{GW: b.MCP}, Audit: rec, DB: d.DB,
				Prompts: d.Prompts, Risk: reg, Halts: b.Halts, Traces: b.Traces,
			}
			if s := cfg.Sentinel; s != nil {
				a.Sentinel = sentinel.Sentinel{FlagAt: s.FlagAt, QuarantineAt: s.QuarantineAt}
				a.Judge = s.Judge
				if bl := s.Baseline; bl != nil && bl.Enabled {
					a.Sentinel.MinRuns, a.Sentinel.MinSupport = bl.MinRuns, bl.MinSupport
					a.Baselines = baseline.Store{DB: d.DB}
				}
			}
			d.Worker(a)
		}
	}
	if cfg.A2A != nil {
		if d.Runs == nil {
			return nil, errors.New("agentgw: a2a requires temporal")
		}
		if b.A2A, err = buildA2A(cfg, d, az, rec, resolver); err != nil {
			return nil, err
		}
		b.A2A.Routes(mux, d.Authn)
	}
	b.Handler = httpx.Harden(httpx.LogRequests(mux, d.Log))
	return b, nil
}

func buildA2A(cfg Config, d Deps, az *authz.Authorizer, rec audit.Recorder, records *agents.Resolver) (*a2agw.Server, error) {
	a := cfg.A2A
	raw, err := devmode.Secret(a.CardKeyEnv, d.Getenv(a.CardKeyEnv), cfg.Development)
	if err != nil {
		return nil, fmt.Errorf("agentgw: %w", err)
	}
	seed, err := base64.StdEncoding.DecodeString(raw)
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
		Records: records, AllowedTools: a.AllowedTools, ForceHITLTools: a.ForceHITLTools, Card: card, Log: d.Log,
		Halt: d.Plane.State, Governor: d.Plane.Bus,
	}, nil
}

// reaperInterval is lease_reaper_interval_seconds, 30 s when unset.
func reaperInterval(cfg Config) time.Duration {
	if cfg.LeaseReaperIntervalSeconds > 0 {
		return time.Duration(cfg.LeaseReaperIntervalSeconds) * time.Second
	}
	return 30 * time.Second
}
