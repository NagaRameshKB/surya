package tlspolicy

import (
	"context"
	"crypto/tls"
	"crypto/x509"
	"fmt"
	"net"
	"os"
	"path/filepath"

	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgxpool"
)

// Pool opens a PostgreSQL pool from dsn with the policy applied (see ApplyPG).
func (m Mode) Pool(ctx context.Context, dsn string) (*pgxpool.Pool, error) {
	pc, err := pgxpool.ParseConfig(dsn)
	if err != nil {
		return nil, err
	}
	if err := m.ApplyPG(&pc.ConnConfig.Config); err != nil {
		return nil, err
	}
	return pgxpool.NewWithConfig(ctx, pc)
}

// CheckListener refuses, in Required mode, a plaintext listener that is reachable from other
// hosts. A listener with TLS, or one bound to loopback, is always accepted.
func (m Mode) CheckListener(addr string, hasTLS bool) error {
	if hasTLS {
		return nil
	}
	host, _, err := net.SplitHostPort(addr)
	if err != nil {
		return fmt.Errorf("tlspolicy: listen %q: %w", addr, err)
	}
	if !m.PlaintextAllowed(host) {
		return fmt.Errorf("tlspolicy: listen %s has no tls block; post_quantum_tls: required needs one", addr)
	}
	return nil
}

// Client builds a client TLS config under the policy, trusting caFile when set (otherwise the
// system roots) and checking serverName when set.
func (m Mode) Client(caFile, serverName string) (*tls.Config, error) {
	c := &tls.Config{ServerName: serverName}
	if caFile != "" {
		pem, err := os.ReadFile(filepath.Clean(caFile))
		if err != nil {
			return nil, fmt.Errorf("tlspolicy: ca file: %w", err)
		}
		c.RootCAs = x509.NewCertPool()
		if !c.RootCAs.AppendCertsFromPEM(pem) {
			return nil, fmt.Errorf("tlspolicy: ca file %s holds no certificates", caFile)
		}
	}
	return m.Apply(c), nil
}

// Conn opens one PostgreSQL connection from dsn with the policy applied (operator CLI).
func (m Mode) Conn(ctx context.Context, dsn string) (*pgx.Conn, error) {
	cc, err := pgx.ParseConfig(dsn)
	if err != nil {
		return nil, err
	}
	if err := m.ApplyPG(&cc.Config); err != nil {
		return nil, err
	}
	return pgx.ConnectConfig(ctx, cc)
}

// FromEnv reads the mode for processes without a config file (SURYA_POST_QUANTUM_TLS).
func FromEnv(getenv func(string) string) (Mode, error) {
	return Parse(getenv("SURYA_POST_QUANTUM_TLS"))
}
