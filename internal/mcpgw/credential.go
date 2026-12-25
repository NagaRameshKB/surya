package mcpgw

import (
	"context"
	"crypto/rand"
	"encoding/hex"
	"time"

	"github.com/NagaRameshKB/surya/internal/secrets"
)

// credential leases a task-scoped credential for server (60–300 s) and returns a release
// func that revokes it. Servers configured with NoCredential get an empty bearer.
func (g *Gateway) credential(ctx context.Context, server, taskID, tool, target string) (string, func(), error) {
	backend, ok := g.Backends[server]
	switch {
	case !ok:
		return "", nil, errNoBackend
	case backend == NoCredential:
		return "", func() {}, nil
	}
	lease, err := g.Leases.Issue(ctx, secrets.Request{
		Backend: backend, TaskID: taskID, Tool: tool,
		Target: target, TTL: g.leaseTTL(),
	})
	if err != nil {
		return "", nil, err
	}
	return lease.Credential.Secret, func() { _ = g.Leases.Revoke(context.WithoutCancel(ctx), lease.ID) }, nil
}

func (g *Gateway) leaseTTL() time.Duration {
	if g.LeaseTTL > 0 {
		return g.LeaseTTL
	}
	return 60 * time.Second
}

func (g *Gateway) callTimeout() time.Duration {
	if g.CallTimeout > 0 {
		return g.CallTimeout
	}
	return 30 * time.Second
}

func newID() string {
	b := make([]byte, 16)
	_, _ = rand.Read(b)
	return hex.EncodeToString(b)
}
