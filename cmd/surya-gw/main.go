// Command surya-gw is the SURYA LLM gateway: an OpenAI-compatible API in front of local and
// cloud model providers, governed by OIDC, OPA, FinOps budgets and the hash-chained audit log.
//
//	surya-gw -config /etc/surya/gateway.yaml
package main

import (
	"context"
	"errors"
	"flag"
	"fmt"
	"io"
	"log/slog"
	"net/http"
	"os"
	"os/signal"
	"syscall"
	"time"

	"github.com/jackc/pgx/v5/pgxpool"

	"github.com/NagaRameshKB/surya/internal/authn"
	"github.com/NagaRameshKB/surya/internal/llmgw/gwconfig"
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
	if err := fs.Parse(args); err != nil {
		return err
	}
	cfg, err := gwconfig.Load(*path)
	if err != nil {
		return err
	}
	log := slog.New(slog.NewJSONHandler(stderr, nil))
	dsn := getenv(cfg.DatabaseDSNEnv)
	if dsn == "" {
		return fmt.Errorf("%s is not set", cfg.DatabaseDSNEnv)
	}
	pool, err := pgxpool.New(ctx, dsn)
	if err != nil {
		return err
	}
	defer pool.Close()
	v, err := authn.New(ctx, authn.Config{
		IssuerURL: cfg.OIDC.Issuer, Audience: cfg.OIDC.Audience, AllowedClients: cfg.OIDC.AllowedClients,
	})
	if err != nil {
		return err
	}
	h, err := gwconfig.Build(ctx, cfg, gwconfig.Deps{DB: pool, Authn: v.Middleware, Getenv: getenv, Log: log})
	if err != nil {
		return err
	}
	return serve(ctx, gwconfig.Server(cfg.Listen, h), cfg, log)
}

func serve(ctx context.Context, srv *http.Server, cfg gwconfig.Config, log *slog.Logger) error {
	errc := make(chan error, 1)
	go func() {
		log.Info("listening", "addr", srv.Addr, "tls", cfg.TLS != nil)
		if cfg.TLS != nil {
			errc <- srv.ListenAndServeTLS(cfg.TLS.CertFile, cfg.TLS.KeyFile)
			return
		}
		errc <- srv.ListenAndServe()
	}()
	select {
	case err := <-errc:
		return err
	case <-ctx.Done():
	}
	shutdown, cancel := context.WithTimeout(context.Background(), 30*time.Second)
	defer cancel()
	if err := srv.Shutdown(shutdown); err != nil {
		return err
	}
	if err := <-errc; !errors.Is(err, http.ErrServerClosed) {
		return err
	}
	return nil
}
