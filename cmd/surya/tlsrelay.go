package main

import (
	"context"
	"flag"
	"fmt"
	"io"
	"log/slog"
	"os/signal"
	"strings"
	"syscall"

	"github.com/NagaRameshKB/surya/internal/tlspolicy"
)

const tlsRelayUsage = "usage: surya tls-relay --upstream 127.0.0.1:<port> --cert f --key f --client-ca f --allow-cn a,b [--listen :11443]"

// tlsRelay terminates TLS 1.3 (hybrid post-quantum groups only, mutual TLS) in front of a
// plaintext server on loopback, such as Ollama in deploy/compose:
//
//	surya tls-relay --listen :11443 --upstream 127.0.0.1:11434 --cert tls.crt --key tls.key \
//	  --client-ca ca.crt --allow-cn surya-gw,surya-agentgw
func tlsRelay(ctx context.Context, args []string, errOut io.Writer) int {
	fs := flag.NewFlagSet("surya tls-relay", flag.ContinueOnError)
	fs.SetOutput(errOut)
	r := tlspolicy.Relay{}
	fs.StringVar(&r.Listen, "listen", ":11443", "TLS listen address")
	fs.StringVar(&r.Upstream, "upstream", "", "plaintext upstream, a loopback host:port")
	fs.StringVar(&r.CertFile, "cert", "", "server certificate (PEM)")
	fs.StringVar(&r.KeyFile, "key", "", "server key (PEM)")
	fs.StringVar(&r.ClientCAFile, "client-ca", "", "trust root for client certificates (PEM)")
	allow := fs.String("allow-cn", "", "comma-separated client certificate common names")
	fs.IntVar(&r.MaxConns, "max-conns", 256, "concurrent connections")
	if err := fs.Parse(args); err != nil || fs.NArg() != 0 {
		fmt.Fprintln(errOut, tlsRelayUsage)
		return 2
	}
	if *allow != "" {
		r.AllowedClients = strings.Split(*allow, ",")
	}
	if err := r.Validate(); err != nil {
		fmt.Fprintln(errOut, err)
		fmt.Fprintln(errOut, tlsRelayUsage)
		return 2
	}
	r.Log = slog.New(slog.NewJSONHandler(errOut, nil))
	ctx, stop := signal.NotifyContext(ctx, syscall.SIGINT, syscall.SIGTERM)
	defer stop()
	r.Log.Info("tls-relay: listening", "listen", r.Listen, "upstream", r.Upstream)
	if err := r.Run(ctx); err != nil {
		r.Log.Error("tls-relay: stopped", "err", err)
		return 1
	}
	return 0
}
