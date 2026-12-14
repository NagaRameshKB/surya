package tlspolicy

import (
	"crypto/tls"
	"fmt"

	"github.com/jackc/pgx/v5/pgconn"
)

// ApplyPG applies the policy to a parsed PostgreSQL connection config: every TLS attempt is
// TLS 1.3 (hybrid groups only in Required mode). In Required mode plaintext attempts to a
// non-local host are removed, and so are TLS attempts that verify no certificate
// (sslmode=require, prefer, allow); if none remain the config is refused, so the DSN must use
// sslmode=verify-full (or verify-ca).
func (m Mode) ApplyPG(c *pgconn.Config) error {
	all := []*pgconn.FallbackConfig{{Host: c.Host, Port: c.Port, TLSConfig: c.TLSConfig}}
	all = append(all, c.Fallbacks...)
	var keep []*pgconn.FallbackConfig
	for _, f := range all {
		switch {
		case f.TLSConfig == nil && !m.PlaintextAllowed(f.Host):
			continue
		case f.TLSConfig != nil && unverified(f.TLSConfig) && !m.PlaintextAllowed(f.Host):
			continue // sslmode=require/prefer/allow: encrypted to anyone, no better than plaintext
		case f.TLSConfig != nil:
			f.TLSConfig = m.Apply(f.TLSConfig)
		}
		keep = append(keep, f)
	}
	if len(keep) == 0 {
		return fmt.Errorf("tlspolicy: postgres %s: post_quantum_tls is required, use sslmode=verify-full", c.Host)
	}
	c.Host, c.Port, c.TLSConfig = keep[0].Host, keep[0].Port, keep[0].TLSConfig
	c.Fallbacks = keep[1:]
	return nil
}

// unverified reports a TLS config that checks no server certificate at all. pgx's verify-ca
// sets InsecureSkipVerify too, but verifies the chain itself in VerifyPeerCertificate.
func unverified(c *tls.Config) bool {
	return c.InsecureSkipVerify && c.VerifyPeerCertificate == nil && c.VerifyConnection == nil
}
