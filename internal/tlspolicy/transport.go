package tlspolicy

import (
	"crypto/tls"
	"errors"
	"fmt"
	"net/http"
	"net/url"
)

// ErrPlaintext is returned for a plaintext request that Required mode refuses.
var ErrPlaintext = errors.New("tlspolicy: plaintext http to a non-local host is refused (post_quantum_tls: required)")

// HardenTransport makes t follow the policy: TLS 1.3 (hybrid groups only in Required mode),
// and in Required mode plain http:// only to loopback. The plaintext check runs in t.Proxy,
// which the transport consults for every request, so t stays an *http.Transport.
func (m Mode) HardenTransport(t *http.Transport) {
	t.TLSClientConfig = m.Apply(t.TLSClientConfig)
	next := t.Proxy
	t.Proxy = func(r *http.Request) (*url.URL, error) {
		if r.URL.Scheme == "http" && !m.PlaintextAllowed(r.URL.Hostname()) {
			return nil, fmt.Errorf("%w: %s", ErrPlaintext, r.URL.Host)
		}
		if next == nil {
			return nil, nil
		}
		return next(r)
	}
}

// HardenDefaultTransport applies the policy to http.DefaultTransport, which every outbound
// client without its own transport uses: model providers, OIDC discovery and JWKS, OTLP,
// token exchange, A2A peers. Call it once at startup, before any request.
func (m Mode) HardenDefaultTransport() error {
	t, ok := http.DefaultTransport.(*http.Transport)
	if !ok {
		return errors.New("tlspolicy: http.DefaultTransport is not an *http.Transport")
	}
	m.HardenTransport(t)
	return nil
}

// LinkTransport returns a new transport for one outbound link (a model server) that trusts
// caFile instead of the system roots and, when certFile is set, presents that client
// certificate. It follows the policy like every other transport, so the internal CA is
// trusted for this link only and never added to the process's roots.
func (m Mode) LinkTransport(caFile, certFile, keyFile string) (*http.Transport, error) {
	if caFile == "" || (certFile == "") != (keyFile == "") {
		return nil, errors.New("tlspolicy: a link needs ca_file, and cert_file and key_file go together")
	}
	c, err := m.Client(caFile, "")
	if err != nil {
		return nil, err
	}
	if certFile != "" {
		cert, err := tls.LoadX509KeyPair(certFile, keyFile)
		if err != nil {
			return nil, fmt.Errorf("tlspolicy: client certificate: %w", err)
		}
		c.Certificates = []tls.Certificate{cert}
	}
	base, ok := http.DefaultTransport.(*http.Transport)
	if !ok {
		return nil, errors.New("tlspolicy: http.DefaultTransport is not an *http.Transport")
	}
	t := base.Clone()
	t.TLSClientConfig = c
	m.HardenTransport(t)
	return t, nil
}
