package authn

import (
	"context"
	"errors"
	"testing"
)

// groupsClaims is a Dex-shaped token: no SURYA claims, everything in groups.
func (is *issuer) groupsClaims(groups ...any) map[string]any {
	c := is.claims()
	for _, k := range []string{"surya_tenant", "surya_env", "surya_env_kind", "surya_roles", "acr"} {
		delete(c, k)
	}
	c["groups"] = groups
	return c
}

func TestClaimsFromGroups(t *testing.T) {
	is := newIssuer(t)
	v := newVerifier(t, is, Config{ClaimsFromGroups: &GroupClaims{Prefix: "surya:"}, Development: true})
	good := is.groupsClaims("surya:tenant:"+tenantA, "surya:env:"+envA, "surya:env-kind:dev",
		"surya:role:operator", "surya:role:approver", "other-team")
	p, err := v.Verify(context.Background(), is.sign(t, good))
	if err != nil {
		t.Fatal(err)
	}
	if p.TenantID != tenantA || p.EnvironmentID != envA || p.EnvKind != "dev" || !p.HasRole("operator") ||
		!p.HasRole("approver") || p.HasRole("other-team") || p.ACR != "" {
		t.Fatalf("principal %+v", p)
	}
	mixed := is.groupsClaims("surya:tenant:"+tenantA, "surya:env:"+envA, "surya:env-kind:dev")
	mixed["surya_roles"] = []any{"admin"}
	cases := map[string]map[string]any{
		"two tenants": is.groupsClaims("surya:tenant:"+tenantA, "surya:tenant:"+envA, "surya:env:"+envA, "surya:env-kind:dev"),
		"no env":      is.groupsClaims("surya:tenant:"+tenantA, "surya:env-kind:dev"),
		"no groups":   is.groupsClaims(),
		"bad tenant":  is.groupsClaims("surya:tenant:acme", "surya:env:"+envA, "surya:env-kind:dev"),
		"bad kind":    is.groupsClaims("surya:tenant:"+tenantA, "surya:env:"+envA, "surya:env-kind:root"),
		"unknown":     is.groupsClaims("surya:tenant:"+tenantA, "surya:env:"+envA, "surya:env-kind:dev", "surya:acr:mfa"),
		"malformed":   is.groupsClaims("surya:tenant:"+tenantA, "surya:env:"+envA, "surya:env-kind:dev", "surya:role"),
		"mixed":       mixed,
		"native only": is.claims(),
	}
	for name, c := range cases {
		if _, err := v.Verify(context.Background(), is.sign(t, c)); !errors.Is(err, ErrUnauthenticated) {
			t.Errorf("%s: accepted (%v)", name, err)
		}
	}
	// Without the mapping, groups mean nothing: a Dex token has no tenant and is refused.
	plain := newVerifier(t, is, Config{})
	if _, err := plain.Verify(context.Background(), is.sign(t, good)); !errors.Is(err, ErrUnauthenticated) {
		t.Errorf("groups honoured without the mapping: %v", err)
	}
	empty := newVerifier(t, is, Config{ClaimsFromGroups: &GroupClaims{}, Development: true})
	if _, err := empty.Verify(context.Background(), is.sign(t, good)); !errors.Is(err, ErrUnauthenticated) {
		t.Errorf("empty prefix accepted: %v", err)
	}
}

func TestClaimsFromGroupsNeedsDevelopment(t *testing.T) {
	is := newIssuer(t)
	_, err := New(context.Background(), Config{IssuerURL: is.srv.URL, Audience: aud, ClaimsFromGroups: &GroupClaims{Prefix: "surya:"}})
	if !errors.Is(err, ErrGroupsNeedDevelopment) {
		t.Fatalf("production process accepted claims_from_groups: %v", err)
	}
}
