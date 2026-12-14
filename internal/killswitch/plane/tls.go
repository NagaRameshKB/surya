package plane

import (
	"fmt"
	"net/url"
	"strings"

	"github.com/nats-io/nats.go"

	"github.com/NagaRameshKB/surya/internal/tlspolicy"
)

// natsTLS returns the connection options that apply the TLS policy to the NATS link. Any
// tls:// server makes the connection TLS 1.3 only (hybrid groups only when required), with
// ca_file as the trust root when set. In required mode a nats:// (plaintext) server that is
// not on this host is refused.
func natsTLS(c Config) ([]nats.Option, error) {
	mode, err := tlspolicy.Parse(c.PostQuantumTLS)
	if err != nil {
		return nil, fmt.Errorf("plane: %w", err)
	}
	if (c.NATS.CertFile == "") != (c.NATS.KeyFile == "") {
		return nil, fmt.Errorf("plane: nats cert_file and key_file go together")
	}
	secure := c.NATS.CAFile != "" || c.NATS.CertFile != ""
	for _, raw := range strings.Split(c.NATS.URL, ",") {
		u, err := url.Parse(strings.TrimSpace(raw))
		if err != nil {
			return nil, fmt.Errorf("plane: nats url: %w", err)
		}
		switch {
		case u.Scheme == "tls":
			secure = true
		case !mode.PlaintextAllowed(u.Hostname()):
			return nil, fmt.Errorf("plane: nats %s is plaintext; post_quantum_tls: required needs tls://", u.Host)
		}
	}
	if !secure {
		return nil, nil
	}
	opts := []nats.Option{nats.Secure(mode.Apply(nil))}
	if c.NATS.CAFile != "" {
		opts = append(opts, nats.RootCAs(c.NATS.CAFile))
	}
	if c.NATS.CertFile != "" {
		opts = append(opts, nats.ClientCert(c.NATS.CertFile, c.NATS.KeyFile))
	}
	return opts, nil
}
