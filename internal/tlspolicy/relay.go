package tlspolicy

import (
	"context"
	"crypto/tls"
	"crypto/x509"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"net"
	"os"
	"path/filepath"
	"slices"
	"sync"
	"sync/atomic"
	"time"
)

// Relay terminates TLS in front of a plaintext server on the same host (deploy/compose: the
// Ollama model server, which has no TLS listener). It is a byte relay, not a proxy: it never
// parses or rewrites traffic. The listener is always Required mode (TLS 1.3, hybrid
// post-quantum groups only) and needs a client certificate from ClientCAFile whose common name
// is in AllowedClients. The upstream must be a loopback address, so plaintext never crosses a
// network (docs/design/oss-08-correctness-gaps.md).
type Relay struct {
	Listen         string   // e.g. ":11443"
	Upstream       string   // loopback host:port, e.g. "127.0.0.1:11434"
	CertFile       string   // server certificate (PEM)
	KeyFile        string   // its key
	ClientCAFile   string   // trust root for client certificates
	AllowedClients []string // client certificate common names that may connect

	MaxConns         int           // concurrent connections; default 256
	HandshakeTimeout time.Duration // default 10 s
	IdleTimeout      time.Duration // no bytes either way for this long closes; default 5 min
	Log              *slog.Logger
}

// ErrUpstreamNotLocal is returned when the relay's upstream is not a loopback address.
var ErrUpstreamNotLocal = errors.New("tlspolicy: relay upstream must be a loopback host:port")

// Validate checks the settings without touching the files. It fails closed.
func (r Relay) Validate() error {
	host, port, err := net.SplitHostPort(r.Upstream)
	if err != nil || port == "" || host == "" || host[0] == '/' || !IsLocal(host) {
		return fmt.Errorf("%w: %q", ErrUpstreamNotLocal, r.Upstream)
	}
	switch {
	case r.Listen == "":
		return errors.New("tlspolicy: relay listen address is empty")
	case r.CertFile == "" || r.KeyFile == "" || r.ClientCAFile == "":
		return errors.New("tlspolicy: relay needs a certificate, its key and a client CA")
	case len(r.AllowedClients) == 0 || slices.Contains(r.AllowedClients, ""):
		return errors.New("tlspolicy: relay needs the client certificate names it allows")
	}
	return nil
}

// Config builds the listener's TLS configuration: Required mode, mutual TLS, and a check that
// the verified client certificate names an allowed client.
func (r Relay) Config() (*tls.Config, error) {
	if err := r.Validate(); err != nil {
		return nil, err
	}
	cert, err := tls.LoadX509KeyPair(r.CertFile, r.KeyFile)
	if err != nil {
		return nil, fmt.Errorf("tlspolicy: relay certificate: %w", err)
	}
	pem, err := os.ReadFile(filepath.Clean(r.ClientCAFile))
	if err != nil {
		return nil, fmt.Errorf("tlspolicy: relay client CA: %w", err)
	}
	pool := x509.NewCertPool()
	if !pool.AppendCertsFromPEM(pem) {
		return nil, fmt.Errorf("tlspolicy: relay client CA %s holds no certificates", r.ClientCAFile)
	}
	allowed := slices.Clone(r.AllowedClients)
	return Required.Apply(&tls.Config{
		Certificates: []tls.Certificate{cert}, ClientCAs: pool,
		ClientAuth: tls.RequireAndVerifyClientCert,
		VerifyConnection: func(cs tls.ConnectionState) error {
			if len(cs.PeerCertificates) == 0 || !slices.Contains(allowed, cs.PeerCertificates[0].Subject.CommonName) {
				return errors.New("tlspolicy: relay client certificate is not allowed")
			}
			return nil
		},
	}), nil
}

// Run listens on r.Listen and relays until ctx ends.
func (r Relay) Run(ctx context.Context) error {
	cfg, err := r.Config()
	if err != nil {
		return err
	}
	ln, err := (&net.ListenConfig{}).Listen(ctx, "tcp", r.Listen)
	if err != nil {
		return err
	}
	return r.Serve(ctx, ln, cfg)
}

// Serve relays connections accepted on ln (plain TCP) using cfg from Config. It closes ln.
func (r Relay) Serve(ctx context.Context, ln net.Listener, cfg *tls.Config) error {
	r = r.withDefaults()
	stop := context.AfterFunc(ctx, func() { _ = ln.Close() })
	defer stop()
	defer ln.Close()
	sem := make(chan struct{}, r.MaxConns)
	var wg sync.WaitGroup
	defer wg.Wait()
	for {
		c, err := ln.Accept()
		if err != nil {
			if ctx.Err() != nil {
				return nil
			}
			return err
		}
		select {
		case sem <- struct{}{}:
		default:
			r.Log.Warn("relay: connection limit reached; refused", "remote", c.RemoteAddr().String())
			_ = c.Close()
			continue
		}
		wg.Go(func() {
			defer func() { <-sem }()
			r.handle(ctx, tls.Server(c, cfg))
		})
	}
}

func (r Relay) withDefaults() Relay {
	if r.MaxConns <= 0 {
		r.MaxConns = 256
	}
	if r.HandshakeTimeout <= 0 {
		r.HandshakeTimeout = 10 * time.Second
	}
	if r.IdleTimeout <= 0 {
		r.IdleTimeout = 5 * time.Minute
	}
	if r.Log == nil {
		r.Log = slog.New(slog.DiscardHandler)
	}
	return r
}

func (r Relay) handle(ctx context.Context, c *tls.Conn) {
	defer c.Close()
	hctx, cancel := context.WithTimeout(ctx, r.HandshakeTimeout)
	err := c.HandshakeContext(hctx)
	cancel()
	if err != nil {
		r.Log.Warn("relay: handshake refused", "remote", c.RemoteAddr().String(), "err", err)
		return
	}
	up, err := (&net.Dialer{Timeout: 5 * time.Second}).DialContext(ctx, "tcp", r.Upstream)
	if err != nil { // fail closed: the client sees the connection end, never a fallback
		r.Log.Warn("relay: upstream unavailable", "err", err)
		return
	}
	defer up.Close()
	stop := context.AfterFunc(ctx, func() { _ = c.Close(); _ = up.Close() })
	defer stop()
	var last atomic.Int64
	last.Store(time.Now().UnixNano())
	errs := make(chan error, 2)
	go func() { errs <- r.pipe(up, c, &last) }()
	go func() { errs <- r.pipe(c, up, &last) }()
	for range 2 {
		if err := <-errs; err != nil { // one side failed or went idle: end both
			_ = c.Close()
			_ = up.Close()
		}
	}
}

// pipe copies src to dst. Reads time out after IdleTimeout without bytes in either direction
// (last is shared). On a clean EOF it half-closes dst and returns nil.
func (r Relay) pipe(dst, src net.Conn, last *atomic.Int64) error {
	buf := make([]byte, 32<<10)
	for {
		_ = src.SetReadDeadline(time.Now().Add(r.IdleTimeout))
		n, err := src.Read(buf)
		if n > 0 {
			last.Store(time.Now().UnixNano())
			_ = dst.SetWriteDeadline(time.Now().Add(r.IdleTimeout))
			if _, werr := dst.Write(buf[:n]); werr != nil {
				return werr
			}
		}
		var ne net.Error
		switch {
		case err == nil:
		case errors.Is(err, io.EOF):
			if cw, ok := dst.(interface{ CloseWrite() error }); ok {
				_ = cw.CloseWrite()
			}
			return nil
		case errors.As(err, &ne) && ne.Timeout() && time.Since(time.Unix(0, last.Load())) < r.IdleTimeout:
			// the other direction is active (a long streamed answer): keep waiting
		default:
			return err
		}
	}
}
