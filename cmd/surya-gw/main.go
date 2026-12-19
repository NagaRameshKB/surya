// Command surya-gw is the SURYA LLM gateway: an OpenAI-compatible API in front of local and
// cloud model providers, governed by OIDC, OPA, FinOps budgets and the hash-chained audit log.
//
//	surya-gw -config /etc/surya/gateway.yaml [-development]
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

	"github.com/NagaRameshKB/surya/internal/authn"
	"github.com/NagaRameshKB/surya/internal/devmode"
	"github.com/NagaRameshKB/surya/internal/httpx"
	"github.com/NagaRameshKB/surya/internal/killswitch/plane"
	"github.com/NagaRameshKB/surya/internal/llmgw/gwconfig"
	"github.com/NagaRameshKB/surya/internal/tlspolicy"
)

func main() {
	ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
	defer stop()
	if err := run(ctx, os.Args[1:], os.Getenv, os.Stderr); err != nil {
		fmt.Fprintln(os.Stderr, "surya-gw:", err)
		os.Exit(1)
	}
}

func run(ctx context.Context, args []string, getenv func(string) string, stderr io.Writer) error {
	fs := flag.NewFlagSet("surya-gw", flag.ContinueOnError)
	fs.SetOutput(stderr)
	path := fs.String("config", "/etc/surya/gateway.yaml", "gateway configuration file")
	dev := fs.Bool("development", false, "accept the quick start's development keys and certificates (never in production)")
	if err := fs.Parse(args); err != nil {
		return err
	}
	cfg, err := gwconfig.Load(*path)
	if err != nil {
		return err
	}
	cfg.Development = *dev
	log := slog.New(slog.NewJSONHandler(stderr, nil))
	dsn := getenv(cfg.DatabaseDSNEnv)
	if dsn == "" {
		return fmt.Errorf("%s is not set", cfg.DatabaseDSNEnv)
	}
	if err := devmode.Preflight(*dev, log, "surya-gw", getenv, dsn, cfg.CertFiles()...); err != nil {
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
	h, err := gwconfig.Build(ctx, cfg, gwconfig.Deps{
		DB: pool, Authn: v.Middleware, Getenv: getenv, Log: log, Halt: p.State, Gov: p.Bus,
	})
	if err != nil {
		return err
	}
	cert, key := "", ""
	if cfg.TLS != nil {
		cert, key = cfg.TLS.CertFile, cfg.TLS.KeyFile
	}
	return httpx.ServeDrained(ctx, gwconfig.Server(cfg.Listen, devmode.Mark(*dev, h), mode), cert, key, httpx.DrainDelay, log)
}
