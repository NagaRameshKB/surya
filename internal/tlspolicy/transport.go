package tlspolicy

import (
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
