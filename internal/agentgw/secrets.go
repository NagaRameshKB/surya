package agentgw

import (
	"context"
	"encoding/base64"
	"fmt"
	"net/http"
	"os"
	"path/filepath"
	"strings"
	"time"

	"github.com/NagaRameshKB/surya/internal/devmode"
	"github.com/NagaRameshKB/surya/internal/envmgr"
	"github.com/NagaRameshKB/surya/internal/secrets"
)

// bindSecrets registers the platform-defined secret backends and binds every lease to the
// backend the caller's environment names (Rule 26, M6).
func bindSecrets(cfg Config, broker *secrets.Broker, profiles *envmgr.Profiles, client *http.Client) {
	for _, b := range cfg.SecretBackends {
		file := filepath.Clean(b.SubjectTokenFile)
		broker.RegisterShared(b.Name, &secrets.TokenExchange{
			Endpoint: b.TokenEndpoint, RevokeURL: b.RevokeEndpoint, ClientID: b.ClientID, HTTP: client,
			AllowedTarget: b.Audiences,
			SubjectToken: func(context.Context) (string, error) { // projected token, re-read per lease
				raw, err := os.ReadFile(file)
				return strings.TrimSpace(string(raw)), err
			},
		})
	}
	grants := grantsOf(cfg)
	broker.EnvBackend = func(ctx context.Context, tenantID, envID string) (string, error) {
		s, err := profiles.Settings(ctx, tenantID, envID)
		if err != nil {
			return "", err
		}
		// Shared backends are registered by name only, so the grant is the tenant boundary.
		if err := grants.check(tenantID, s.Name, s.SecretBackend); err != nil {
			return "", err
		}
		return s.SecretBackend, nil
	}
}

var secretsClient = &http.Client{Timeout: 10 * time.Second}

// handleSealer builds the sealer for revocation handles from kek_env, when it is set. Parse
// already requires kek_env for any backend with a revoke_endpoint.
func handleSealer(cfg Config, getenv func(string) string) (*secrets.Sealer, error) {
	if cfg.KEKEnv == "" {
		return nil, nil
	}
	raw, err := devmode.Secret(cfg.KEKEnv, getenv(cfg.KEKEnv), cfg.Development)
	if err != nil {
		return nil, fmt.Errorf("agentgw: %w", err)
	}
	kek, err := base64.StdEncoding.DecodeString(raw)
	if err != nil || len(kek) != 32 {
		return nil, fmt.Errorf("agentgw: %s must be 32 bytes, base64-encoded", cfg.KEKEnv)
	}
	return secrets.NewSealer(kek)
}
