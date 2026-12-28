package agentgw

import (
	"context"
	"errors"

	"github.com/NagaRameshKB/surya/internal/authn"
	"github.com/NagaRameshKB/surya/internal/tenancy"
)

// VerifyFunc checks one kind of token and returns the person or agent it names.
type VerifyFunc func(ctx context.Context, raw string) (tenancy.Principal, error)

var errLaunchAudience = errors.New("agentgw: oidc.launch_audience must differ from the audience of " +
	"surya-agentgw and surya-gw: an agent holds launch tokens, so they may not work as a login")

// Verifiers builds the verifier of logins and the one of launch tokens, which prove who launched a
// run (docs/design/launch-proof.md). The launch verifier is nil without oidc.launch_audience. It
// refuses a token that also works as a login, here or at surya-gw (gatewayAudience, "" if this
// process does not know it).
func (c Config) Verifiers(ctx context.Context, gatewayAudience string) (*authn.Verifier, VerifyFunc, error) {
	ac := authn.Config{
		IssuerURL: c.OIDC.Issuer, Audience: c.OIDC.Audience, AllowedClients: c.OIDC.AllowedClients,
		Algorithms: c.OIDC.Algorithms, ClaimsFromGroups: c.OIDC.ClaimsFromGroups, Development: c.Development,
	}
	launchAud := c.OIDC.LaunchAudience
	if launchAud != "" && (launchAud == c.OIDC.Audience || launchAud == gatewayAudience) {
		return nil, nil, errLaunchAudience
	}
	login, err := authn.New(ctx, ac)
	if err != nil || launchAud == "" {
		return login, nil, err
	}
	ac.Audience, ac.RefuseAudience = launchAud, []string{c.OIDC.Audience}
	if gatewayAudience != "" {
		ac.RefuseAudience = append(ac.RefuseAudience, gatewayAudience)
	}
	launch, err := authn.New(ctx, ac)
	if err != nil {
		return nil, nil, err
	}
	return login, launch.Verify, nil
}
