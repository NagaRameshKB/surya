package main

import (
	"context"
	"crypto/tls"
	"flag"
	"fmt"
	"io"
	"time"

	"github.com/NagaRameshKB/surya/internal/tlspolicy"
)

// tlsCheck probes each peer once and reports the TLS version and key exchange it negotiated:
//
//	surya tls check [--required] [--ca file] postgres://db:5432 nats://nats:4222 https://idp:443
//
// Exit 0: every peer speaks TLS 1.3 (and, with --required, a hybrid post-quantum group).
func tlsCheck(ctx context.Context, args []string, out, errOut io.Writer) int {
	fs := flag.NewFlagSet("surya tls check", flag.ContinueOnError)
	fs.SetOutput(errOut)
	required := fs.Bool("required", false, "fail unless a hybrid post-quantum group is negotiated")
	ca := fs.String("ca", "", "PEM trust roots (default: system roots)")
	timeout := fs.Duration("timeout", 10*time.Second, "per-peer timeout")
	if err := fs.Parse(args); err != nil || fs.NArg() == 0 {
		fmt.Fprintln(errOut, "usage: surya tls check [--required] [--ca file] <https|tls|postgres|nats>://host:port ...")
		return 2
	}
	mode := tlspolicy.Preferred
	if *required {
		mode = tlspolicy.Required
	}
	trust, err := mode.Client(*ca, "")
	if err != nil {
		fmt.Fprintln(errOut, err)
		return 2
	}
	code := 0
	for _, target := range fs.Args() {
		pctx, cancel := context.WithTimeout(ctx, *timeout)
		r, err := mode.Probe(pctx, target, trust)
		cancel()
		if err != nil {
			fmt.Fprintf(out, "FAIL %s: %v\n", target, err)
			code = 1
			continue
		}
		pq := "no (classical key exchange)"
		if r.Hybrid() {
			pq = "yes"
		}
		fmt.Fprintf(out, "ok   %s: %s, %v, post-quantum: %s\n", target, tls.VersionName(r.Version), r.Group, pq)
	}
	return code
}
