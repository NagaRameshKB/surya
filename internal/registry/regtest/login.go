package regtest

import (
	"context"
	"crypto/ed25519"
	"encoding/json"
	"testing"

	"github.com/NagaRameshKB/surya/contracts"
	"github.com/NagaRameshKB/surya/internal/authz"
	"github.com/NagaRameshKB/surya/internal/registry/agents"
	"github.com/NagaRameshKB/surya/internal/registry/signing"
)

// ExternalAgent is a complete agent.v1 record (JSON) of an external agent with tools.
func ExternalAgent(name string, tools ...string) string {
	b := []contracts.ToolBinding{}
	for _, tool := range tools {
		b = append(b, contracts.ToolBinding{Tool: tool})
	}
	raw, _ := json.Marshal(b)
	return `{"apiVersion":"surya.dev/v1","kind":"Agent","name":"` + name + `","runtime":"external","purpose":"Test agent.",
		"owner":{"team":"t","contact":"t@example.com","operators":["u-1"]},"tools":` + string(raw) + `,
		"budget":{"monthly_limit_micro_usd":1000000,"per_run_limit_micro_usd":1000000},
		"limits":{"max_run_minutes":60,"max_tool_calls":100},
		"artifact":{"version":"v1","review_url":"https://example.com/pr/1"}}`
}

type allowAll struct{}

func (allowAll) Decide(context.Context, string, authz.Resource) (authz.Decision, error) {
	return authz.Decision{Allow: true}, nil
}

// BindLogin gives the registered external agent the login (issuer, subject) in ctx's scope.
func BindLogin(t testing.TB, ctx context.Context, r *agents.Registry, priv ed25519.PrivateKey, agent, issuer, subject string) agents.Login {
	t.Helper()
	s := &agents.Logins{Registry: r, Authz: allowAll{}, KeyID: KeyID, Key: signing.Ed25519Private(priv)}
	l, err := s.Bind(ctx, agent, issuer, subject)
	if err != nil {
		t.Fatal(err)
	}
	return l
}
