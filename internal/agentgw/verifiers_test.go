package agentgw

import (
	"context"
	"errors"
	"os"
	"strings"
	"testing"

	"github.com/NagaRameshKB/surya/internal/testoidc"
)

// The proof of who launched a run is no login, and a login is no proof (docs/design/launch-proof.md).
func TestLaunchTokensAndLoginsAreSeparate(t *testing.T) {
	is, ctx := testoidc.New(t), context.Background()
	var c Config
	c.OIDC.Issuer, c.OIDC.Audience, c.OIDC.LaunchAudience = is.URL, "agentgw", "launch"
	c.OIDC.AllowedClients = []string{"chat"}
	login, launch, err := c.Verifiers(ctx, "gw")
	if err != nil {
		t.Fatal(err)
	}
	for name, tc := range map[string]struct {
		aud           []string
		azp           string
		login, launch bool
	}{
		"launch only":            {[]string{"launch"}, "chat", false, true},
		"launch and another API": {[]string{"launch", "account"}, "chat", false, true},
		"login":                  {[]string{"agentgw"}, "chat", true, false},
		"login of surya-gw":      {[]string{"gw"}, "chat", false, false},
		"launch and login":       {[]string{"launch", "agentgw"}, "chat", true, false},
		"launch and gw login":    {[]string{"launch", "gw"}, "chat", false, false},
		"client not allowed":     {[]string{"launch"}, "rogue", false, false},
	} {
		tok := is.Token(t, "", map[string]any{
			"aud": tc.aud, "azp": tc.azp, "surya_roles": []string{"developer"}, "surya_env_kind": "dev",
			"surya_tenant": "11111111-1111-4111-8111-111111111111", "surya_env": "22222222-2222-4222-8222-222222222222",
		})
		if _, err := login.Verify(ctx, tok); (err == nil) != tc.login {
			t.Errorf("%s as a login: %v", name, err)
		}
		if p, err := launch(ctx, tok); (err == nil) != tc.launch || err == nil && p.Subject != "alice" {
			t.Errorf("%s as proof: %v %v", name, p.Subject, err)
		}
	}
}

func TestLaunchAudienceMustBeItsOwn(t *testing.T) {
	is, ctx := testoidc.New(t), context.Background()
	var c Config
	c.OIDC.Issuer, c.OIDC.Audience = is.URL, "agentgw"
	if login, launch, err := c.Verifiers(ctx, ""); err != nil || login == nil || launch != nil {
		t.Fatalf("without launch_audience: %v %v, want logins and no launches", launch != nil, err)
	}
	for _, aud := range []string{"agentgw", "gw"} {
		c.OIDC.LaunchAudience = aud
		if _, _, err := c.Verifiers(ctx, "gw"); !errors.Is(err, errLaunchAudience) {
			t.Errorf("launch audience %s: %v", aud, err)
		}
	}
	c.OIDC.LaunchAudience = "launch"
	is.Close()
	if _, _, err := c.Verifiers(ctx, ""); err == nil {
		t.Error("started without the identity provider")
	}
	raw, err := os.ReadFile("../../deploy/agentgw/agentgw.example.yaml")
	if err != nil {
		t.Fatal(err)
	}
	good := string(raw)
	if c, err := Parse(raw); err != nil || c.OIDC.LaunchAudience != "surya-launch" {
		t.Fatalf("example: %q %v", c.OIDC.LaunchAudience, err)
	}
	if _, err := Parse([]byte(strings.Replace(good, "launch_audience: surya-launch", "launch_audience: surya-agentgw", 1))); !errors.Is(err, errLaunchAudience) {
		t.Errorf("same audience in the file: %v", err)
	}
}
