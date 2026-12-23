// Command surya-demo serves the quick start's stand-ins for the outside world
// (docs/design/quickstart.md, section 8). It is never part of a production install: not in
// the Helm chart, the production Compose file or the air-gap bundle.
//
//	surya-demo llm -listen :8443 -cert f -key f -client-ca f -allow-cn surya-gw,surya-agentgw
//	surya-demo mcp -listen :443 -cert f -key f [-sts-clients surya-agentgw]
//
// llm is a deterministic OpenAI-compatible model (chat completions and embeddings) scripted
// for the core-ops-demo triage agent, so no API key or model download is needed. mcp is the
// demo-ops MCP server (read_metrics, restart_service). Both listen with TLS 1.3 and hybrid
// post-quantum key exchange only; llm also requires a client certificate from the gateways.
// mcp -sts-clients adds a demo token-exchange service (sts.go) for the soak's secret leases.
package main

import (
	"context"
	"crypto/tls"
	"crypto/x509"
	"errors"
	"flag"
	"fmt"
	"io"
	"log/slog"
	"net"
	"net/http"
	"os"
	"os/signal"
	"path/filepath"
	"slices"
	"strings"
	"syscall"
	"time"

	"github.com/NagaRameshKB/surya/internal/tlspolicy"
)

func main() {
	ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
	defer stop()
	if err := run(ctx, os.Args[1:], os.Stderr); err != nil {
		fmt.Fprintln(os.Stderr, "surya-demo:", err)
		os.Exit(1)
	}
}

type options struct {
	listen, cert, key, clientCA string
	allowCN, stsClients         []string
}

func run(ctx context.Context, args []string, stderr io.Writer) error {
	if len(args) == 0 || (args[0] != "llm" && args[0] != "mcp") {
		return errors.New("usage: surya-demo llm|mcp -listen addr -cert f -key f [-client-ca f -allow-cn a,b]")
	}
	mode := args[0]
	fs := flag.NewFlagSet("surya-demo "+mode, flag.ContinueOnError)
	fs.SetOutput(stderr)
	var o options
	var allow, stsClients string
	fs.StringVar(&o.listen, "listen", "", "listen address, e.g. :8443")
	fs.StringVar(&o.cert, "cert", "", "server certificate (PEM)")
	fs.StringVar(&o.key, "key", "", "server key (PEM)")
	fs.StringVar(&o.clientCA, "client-ca", "", "require client certificates from this CA (llm)")
	fs.StringVar(&allow, "allow-cn", "", "client certificate common names allowed, comma-separated (llm)")
	fs.StringVar(&stsClients, "sts-clients", "", "serve a demo token service to these client ids, comma-separated (mcp)")
	if err := fs.Parse(args[1:]); err != nil {
		return err
	}
	if allow != "" {
		o.allowCN = strings.Split(allow, ",")
	}
	if stsClients != "" {
		o.stsClients = strings.Split(stsClients, ",")
	}
	log := slog.New(slog.NewJSONHandler(stderr, nil))
	var tokens *sts
	if len(o.stsClients) > 0 {
		tokens = newSTS(o.stsClients)
	}
	var h http.Handler = mcpHandler(log, tokens)
	if mode == "llm" {
		if o.clientCA == "" || len(o.allowCN) == 0 {
			return errors.New("llm needs -client-ca and -allow-cn: only the gateways may call the model")
		}
		h = llmHandler(log)
	}
	cfg, err := serverTLS(o)
	if err != nil {
		return err
	}
	ln, err := (&net.ListenConfig{}).Listen(ctx, "tcp", o.listen)
	if err != nil {
		return err
	}
	return serve(ctx, ln, cfg, h)
}

// serverTLS is TLS 1.3 with hybrid post-quantum groups only (tlspolicy.Required), plus mutual
// TLS with a common-name allowlist when a client CA is given.
func serverTLS(o options) (*tls.Config, error) {
	if o.listen == "" || o.cert == "" || o.key == "" {
		return nil, errors.New("-listen, -cert and -key are required")
	}
	cert, err := tls.LoadX509KeyPair(o.cert, o.key)
	if err != nil {
		return nil, err
	}
	c := &tls.Config{Certificates: []tls.Certificate{cert}}
	if o.clientCA != "" {
		pem, err := os.ReadFile(filepath.Clean(o.clientCA))
		if err != nil {
			return nil, err
		}
		pool := x509.NewCertPool()
		if !pool.AppendCertsFromPEM(pem) {
			return nil, fmt.Errorf("%s holds no certificates", o.clientCA)
		}
		allowed := slices.Clone(o.allowCN)
		c.ClientCAs, c.ClientAuth = pool, tls.RequireAndVerifyClientCert
		c.VerifyConnection = func(cs tls.ConnectionState) error {
			if len(cs.PeerCertificates) == 0 || !slices.Contains(allowed, cs.PeerCertificates[0].Subject.CommonName) {
				return errors.New("client certificate not allowed")
			}
			return nil
		}
	}
	return tlspolicy.Required.Apply(c), nil
}

func serve(ctx context.Context, ln net.Listener, cfg *tls.Config, h http.Handler) error {
	srv := &http.Server{
		Handler: h, TLSConfig: cfg, ReadHeaderTimeout: 10 * time.Second, ReadTimeout: 30 * time.Second,
		WriteTimeout: time.Minute, MaxHeaderBytes: 64 << 10,
	}
	go func() {
		<-ctx.Done()
		sctx, cancel := context.WithTimeout(context.WithoutCancel(ctx), 5*time.Second)
		defer cancel()
		_ = srv.Shutdown(sctx)
	}()
	if err := srv.ServeTLS(ln, "", ""); !errors.Is(err, http.ErrServerClosed) {
		return err
	}
	return nil
}
