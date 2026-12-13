// Package tlspolicy is the one place SURYA decides how its TLS links are protected (issue 8).
// Every link is TLS 1.3 only. Key exchange prefers the hybrid post-quantum groups that Go
// negotiates by default (X25519MLKEM768 first). In "required" mode classical-only key exchange
// is refused, and so is plaintext to anything that is not on the same host.
package tlspolicy

import (
	"crypto/tls"
	"fmt"
	"net"
)

// Mode is the post_quantum_tls setting.
type Mode string

const (
	// Preferred: TLS 1.3 only; hybrid post-quantum groups first, classical groups allowed.
	Preferred Mode = "preferred"
	// Required: TLS 1.3 only with hybrid post-quantum groups; plaintext only to loopback.
	Required Mode = "required"
)

// HybridGroups are the post-quantum hybrid key exchanges accepted in Required mode.
var HybridGroups = []tls.CurveID{tls.X25519MLKEM768, tls.SecP256r1MLKEM768, tls.SecP384r1MLKEM1024}

// Parse reads a configured mode; empty means Preferred. Anything else fails closed.
func Parse(s string) (Mode, error) {
	switch Mode(s) {
	case "", Preferred:
		return Preferred, nil
	case Required:
		return Required, nil
	}
	return "", fmt.Errorf("tlspolicy: unknown post_quantum_tls mode %q", s)
}

// Apply returns a copy of base (or a new config) that is TLS 1.3 only, with Required mode
// restricted to the hybrid groups. Trust roots, certificates and server names are kept.
func (m Mode) Apply(base *tls.Config) *tls.Config {
	var c *tls.Config
	if base == nil {
		c = &tls.Config{}
	} else {
		c = base.Clone()
	}
	c.MinVersion = tls.VersionTLS13
	c.MaxVersion = 0
	c.CurvePreferences = nil // Go's defaults put X25519MLKEM768 first
	if m != Preferred {
		c.CurvePreferences = append([]tls.CurveID(nil), HybridGroups...)
	}
	return c
}

// PlaintextAllowed reports whether a plaintext link to host is acceptable. In Required mode
// only loopback and unix sockets are, because they never cross a network.
func (m Mode) PlaintextAllowed(host string) bool {
	return m == Preferred || IsLocal(host)
}

// IsLocal reports whether host is a unix socket path, "localhost" or a loopback address.
func IsLocal(host string) bool {
	if h, _, err := net.SplitHostPort(host); err == nil {
		host = h
	}
	if (len(host) > 0 && host[0] == '/') || host == "localhost" {
		return true
	}
	ip := net.ParseIP(host)
	return ip != nil && ip.IsLoopback()
}

// ForLink returns the mode for one link that has its own setting (for example
// database_post_quantum_tls). Empty inherits global. A link setting may tighten the global
// policy but never loosen it: "preferred" under a "required" process fails closed.
func ForLink(global Mode, link string) (Mode, error) {
	if link == "" {
		return global, nil
	}
	m, err := Parse(link)
	if err != nil {
		return "", err
	}
	if global == Required && m != Required {
		return "", fmt.Errorf("tlspolicy: a link cannot be %q when post_quantum_tls is required", link)
	}
	return m, nil
}
