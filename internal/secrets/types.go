package secrets

import (
	"context"
	"errors"
	"time"
)

// TTL bounds (Rule 7).
const (
	MinTTL     = 60 * time.Second
	MaxTTL     = 300 * time.Second
	DefaultTTL = MinTTL
)

// ClampTTL forces a requested TTL into [MinTTL, MaxTTL]; zero or negative means DefaultTTL.
func ClampTTL(d time.Duration) time.Duration {
	switch {
	case d <= 0:
		return DefaultTTL
	case d < MinTTL:
		return MinTTL
	case d > MaxTTL:
		return MaxTTL
	}
	return d
}

// Grant is what a backend is asked to mint.
type Grant struct {
	LeaseID       string
	TenantID      string
	EnvironmentID string
	TaskID        string
	Tool          string
	Target        string
	ExpiresAt     time.Time
}

// Credential is returned to the caller only; it is never persisted.
type Credential struct {
	Kind     string // "postgres-role" | "bearer"
	Username string
	Secret   string
}

// Backend mints and revokes credentials for one environment.
type Backend interface {
	Issue(ctx context.Context, g Grant) (Credential, error)
	Revoke(ctx context.Context, g Grant) error
}

// Request asks for a lease. EnvironmentID, if set, must equal the principal's environment.
type Request struct {
	EnvironmentID string
	Backend       string
	TaskID        string
	Tool          string
	Target        string
	TTL           time.Duration
}

// Lease is an issued credential plus its scope.
type Lease struct {
	ID         string
	Backend    string
	TaskID     string
	Tool       string
	Target     string
	IssuedAt   time.Time
	ExpiresAt  time.Time
	Credential Credential
}

// Errors.
var (
	ErrScope      = errors.New("secrets: request outside the principal's scope")
	ErrNoBackend  = errors.New("secrets: no backend for this environment")
	ErrBadRequest = errors.New("secrets: invalid lease request")
	ErrBackend    = errors.New("secrets: backend failure")
	ErrNotFound   = errors.New("secrets: lease not found")
)
