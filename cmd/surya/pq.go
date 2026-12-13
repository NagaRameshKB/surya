package main

import (
	"context"

	"github.com/jackc/pgx/v5"

	"github.com/NagaRameshKB/surya/internal/tlspolicy"
)

// connect opens a database connection under the TLS policy in SURYA_POST_QUANTUM_TLS.
func connect(ctx context.Context, env func(string) string, dsn string) (*pgx.Conn, error) {
	mode, err := tlspolicy.FromEnv(env)
	if err != nil {
		return nil, err
	}
	return mode.Conn(ctx, dsn)
}
