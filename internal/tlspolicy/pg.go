package tlspolicy

import (
	"fmt"

	"github.com/jackc/pgx/v5/pgconn"
)

// ApplyPG applies the policy to a parsed PostgreSQL connection config: every TLS attempt is
// TLS 1.3 (hybrid groups only in Required mode). In Required mode plaintext attempts to a
// non-local host (sslmode=disable/allow/prefer fallbacks) are removed; if none remain the
// config is refused, so the DSN must use sslmode=require or verify-full.
func (m Mode) ApplyPG(c *pgconn.Config) error {
	all := []*pgconn.FallbackConfig{{Host: c.Host, Port: c.Port, TLSConfig: c.TLSConfig}}
	all = append(all, c.Fallbacks...)
	var keep []*pgconn.FallbackConfig
	for _, f := range all {
		if f.TLSConfig != nil {
			f.TLSConfig = m.Apply(f.TLSConfig)
		} else if !m.PlaintextAllowed(f.Host) {
			continue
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
