package tlspolicy

import (
	"bufio"
	"context"
	"crypto/tls"
	"errors"
	"fmt"
	"io"
	"net"
	"net/url"
	"slices"
)

// Result is what a peer negotiated.
type Result struct {
	Version uint16
	Group   tls.CurveID
}

// Hybrid reports whether the negotiated key exchange is a hybrid post-quantum group.
func (r Result) Hybrid() bool { return slices.Contains(HybridGroups, r.Group) }

// Probe performs one TLS handshake with a peer under the mode and reports the result. The
// target is scheme://host:port: https or tls (TLS from the first byte), postgres (SSLRequest
// first) or nats (INFO line first). cfg carries trust roots; nil means system roots.
func (m Mode) Probe(ctx context.Context, target string, cfg *tls.Config) (Result, error) {
	u, err := url.Parse(target)
	if err != nil || u.Hostname() == "" || u.Port() == "" {
		return Result{}, fmt.Errorf("tlspolicy: probe target %q: want scheme://host:port", target)
	}
	var d net.Dialer
	raw, err := d.DialContext(ctx, "tcp", u.Host)
	if err != nil {
		return Result{}, err
	}
	defer func() { _ = raw.Close() }()
	if dl, ok := ctx.Deadline(); ok {
		_ = raw.SetDeadline(dl)
	}
	switch u.Scheme {
	case "https", "tls":
	case "postgres":
		err = pgSSLRequest(raw)
	case "nats":
		_, err = bufio.NewReader(raw).ReadString('\n') // INFO {...}; TLS follows immediately
	default:
		err = fmt.Errorf("tlspolicy: probe scheme %q: want https, tls, postgres or nats", u.Scheme)
	}
	if err != nil {
		return Result{}, err
	}
	c := m.Apply(cfg)
	if c.ServerName == "" {
		c.ServerName = u.Hostname()
	}
	tc := tls.Client(raw, c)
	if err := tc.HandshakeContext(ctx); err != nil {
		return Result{}, err
	}
	st := tc.ConnectionState()
	return Result{Version: st.Version, Group: st.CurveID}, nil
}

// pgSSLRequest asks a PostgreSQL server to switch to TLS (protocol message SSLRequest).
func pgSSLRequest(c net.Conn) error {
	if _, err := c.Write([]byte{0, 0, 0, 8, 0x04, 0xd2, 0x16, 0x2f}); err != nil {
		return err
	}
	var b [1]byte
	if _, err := io.ReadFull(c, b[:]); err != nil {
		return err
	}
	if b[0] != 'S' {
		return errors.New("tlspolicy: postgres refused TLS (ssl=off)")
	}
	return nil
}
