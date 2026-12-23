// Command surya-agentgw serves the MCP gateway (/mcp/{server}), the HITL approvals API
// (/v1/approvals), the A2A interface (/.well-known/agent-card.json, /message:send, /tasks),
// environments (/v1/environments), the release pipeline (/v1/github/*, /v1/releases/*) and,
// when temporal is configured, runs the AgentRun and EvalRun workers.
//
//	surya-agentgw -config /etc/surya/agentgw.yaml [-development]
//
// -development accepts the quick start's development keys and certificates (never in
// production; docs/design/quickstart.md). It relaxes nothing else.
package main

import (
	"context"
	"flag"
	"fmt"
	"io"
	"log/slog"
	"os"
	"os/signal"
	"syscall"
	"time"

	"go.temporal.io/sdk/client"
	"go.temporal.io/sdk/worker"

	"github.com/NagaRameshKB/surya/internal/agentgw"
	"github.com/NagaRameshKB/surya/internal/authn"
	"github.com/NagaRameshKB/surya/internal/devmode"
	"github.com/NagaRameshKB/surya/internal/httpx"
	"github.com/NagaRameshKB/surya/internal/killswitch/plane"
	"github.com/NagaRameshKB/surya/internal/llmgw/gwconfig"
	"github.com/NagaRameshKB/surya/internal/orchestrator"
	"github.com/NagaRameshKB/surya/internal/release/eval"
	"github.com/NagaRameshKB/surya/internal/tlspolicy"
	"github.com/NagaRameshKB/surya/web"
)

func main() {
	ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
	defer stop()
	if err := run(ctx, os.Args[1:], os.Getenv, os.Stderr); err != nil {
		fmt.Fprintln(os.Stderr, "surya-agentgw:", err)
		os.Exit(1)
	}
}

func run(ctx context.Context, args []string, getenv func(string) string, stderr io.Writer) error {
	fs := flag.NewFlagSet("surya-agentgw", flag.ContinueOnError)
	fs.SetOutput(stderr)
	path := fs.String("config", "/etc/surya/agentgw.yaml", "agent gateway configuration file")
	dev := fs.Bool("development", false, "accept the quick start's development keys and certificates (never in production)")
	if err := fs.Parse(args); err != nil {
		return err
	}
	cfg, err := agentgw.Load(*path)
	if err != nil {
		return err
	}
	cfg.Development = *dev
	log := slog.New(slog.NewJSONHandler(stderr, nil))
	dsn := getenv(cfg.DatabaseDSNEnv)
	if dsn == "" {
		return fmt.Errorf("%s is not set", cfg.DatabaseDSNEnv)
	}
	if err := devmode.Preflight(*dev, log, "surya-agentgw", getenv, dsn, cfg.CertFiles()...); err != nil {
		return err
	}
	mode, err := tlspolicy.Parse(cfg.PostQuantumTLS)
	if err != nil {
		return err
	}
	if err := mode.CheckListener(cfg.Listen, cfg.TLS != nil); err != nil {
		return err
	}
	if err := mode.HardenDefaultTransport(); err != nil {
		return err
	}
	dbMode, err := tlspolicy.ForLink(mode, cfg.DatabasePostQuantumTLS)
	if err != nil {
		return err
	}
	pool, err := dbMode.Pool(ctx, dsn)
	if err != nil {
		return err
	}
	defer pool.Close()
	v, err := authn.New(ctx, authn.Config{
		IssuerURL: cfg.OIDC.Issuer, Audience: cfg.OIDC.Audience, AllowedClients: cfg.OIDC.AllowedClients,
		Algorithms: cfg.OIDC.Algorithms, ClaimsFromGroups: cfg.OIDC.ClaimsFromGroups, Development: *dev,
	})
	if err != nil {
		return err
	}
	p, err := plane.Start(cfg.Config, log)
	if err != nil {
		return err
	}
	defer p.Close()
	d := agentgw.Deps{DB: pool, Authn: v.Middleware, Verify: v.Verify, Getenv: getenv, Log: log, Plane: p, ConsoleUI: web.Dist()}
	var w worker.Worker
	if t := cfg.Temporal; t != nil {
		gcfg, err := gwconfig.Load(t.LLMGatewayConfig)
		if err != nil {
			return err
		}
		gcfg.Development = *dev
		if err := devmode.CheckCertFiles(*dev, gcfg.CertFiles()...); err != nil {
			return fmt.Errorf("surya-agentgw: %s: %w", t.LLMGatewayConfig, err)
		}
		gw, err := gwconfig.BuildGateway(ctx, gcfg, gwconfig.Deps{
			DB: pool, Getenv: getenv, Log: log, Halt: p.State, Gov: p.Bus, TLSMode: mode,
		})
		if err != nil {
			return err
		}
		d.LLM, d.Prompts = gw, gw.Prompts
		opts := client.Options{HostPort: t.HostPort, Namespace: t.Namespace}
		if opts.ConnectionOptions.TLS, err = temporalTLS(mode, t.HostPort, t.TLS); err != nil {
			return err
		}
		c, err := client.DialContext(ctx, opts)
		if err != nil {
			return err
		}
		defer c.Close()
		d.Runs = &orchestrator.Runs{C: c}
		w = worker.New(c, orchestrator.TaskQueue, worker.Options{})
		wf := orchestrator.Workflows{HITLTimeout: time.Duration(t.HITLTimeoutSeconds) * time.Second}
		d.Worker = func(a *orchestrator.Activities) { orchestrator.Register(w, wf, a) }
		d.EvalWorker = func(a *eval.Activities) { eval.Register(w, a) }
	}
	b, err := agentgw.Build(ctx, cfg, d)
	if err != nil {
		return err
	}
	if w != nil {
		if err := w.Start(); err != nil {
			return err
		}
		defer w.Stop()
	}
	cert, key := "", ""
	if cfg.TLS != nil {
		cert, key = cfg.TLS.CertFile, cfg.TLS.KeyFile
	}
	return httpx.ServeDrained(ctx, gwconfig.Server(cfg.Listen, devmode.Mark(*dev, b.Handler), mode), cert, key, httpx.DrainDelay, log)
}
