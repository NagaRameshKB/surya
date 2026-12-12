package authz

import (
	"context"
	"errors"
	"testing"

	"github.com/open-policy-agent/opa/v1/rego"

	"github.com/NagaRameshKB/surya/internal/tenancy"
)

const (
	tenantA = "11111111-1111-4111-8111-111111111111"
	tenantB = "33333333-3333-4333-8333-333333333333"
	envA    = "22222222-2222-4222-8222-222222222222"
)

func ctxFor(roles []string, kind, acr string) context.Context {
	return tenancy.WithPrincipal(context.Background(), tenancy.Principal{
		Issuer: "https://idp", Subject: "alice", TenantID: tenantA, EnvironmentID: envA,
		EnvKind: kind, Roles: roles, ACR: acr,
	})
}

func res(kind string) Resource {
	return Resource{TenantID: tenantA, EnvironmentID: envA, EnvKind: kind}
}

func newAuthz(t *testing.T) *Authorizer {
	t.Helper()
	a, err := New(context.Background())
	if err != nil {
		t.Fatal(err)
	}
	return a
}

func TestAllowAndHITL(t *testing.T) {
	a := newAuthz(t)
	r := res("prod")
	r.RequiresApprovalForWrite = true
	d, err := a.Authorize(ctxFor([]string{"operator"}, "prod", "mfa"), "tool.call.write", r)
	if err != nil || !d.Allow || !d.RequiresHITL {
		t.Fatalf("operator+mfa prod write: %+v %v", d, err)
	}
}

func TestDenials(t *testing.T) {
	a := newAuthz(t)
	cross := res("dev")
	cross.TenantID = tenantB
	cases := map[string]struct {
		ctx    context.Context
		action string
		res    Resource
	}{
		"cross tenant":            {ctxFor([]string{"tenant_admin"}, "dev", "mfa"), "agent.read", cross},
		"prod write without mfa":  {ctxFor([]string{"operator"}, "prod", "pwd"), "tool.call.write", res("prod")},
		"testing acting on prod":  {ctxFor([]string{"tenant_admin"}, "testing", "mfa"), "agent.read", res("prod")},
		"role lacks action":       {ctxFor([]string{"viewer"}, "dev", "mfa"), "tool.call.write", res("dev")},
		"nil roles":               {ctxFor(nil, "dev", "mfa"), "agent.read", res("dev")},
		"unknown action":          {ctxFor([]string{"tenant_admin"}, "dev", "mfa"), "root.shell", res("dev")},
		"no principal in context": {context.Background(), "agent.read", res("dev")},
	}
	for name, c := range cases {
		d, err := a.Authorize(c.ctx, c.action, c.res)
		if !errors.Is(err, ErrDenied) || d.Allow {
			t.Errorf("%s: want ErrDenied, got %+v %v", name, d, err)
		}
	}
}

func TestBrokenPolicyFailsClosed(t *testing.T) {
	ctx := ctxFor([]string{"tenant_admin"}, "dev", "mfa")
	modules := map[string]string{
		"undefined decision":   "package surya.authz\nimport rego.v1\ndecision := x if false\nx := 1\n",
		"non-object decision":  "package surya.authz\nimport rego.v1\ndecision := true\n",
		"missing allow field":  "package surya.authz\nimport rego.v1\ndecision := {\"requires_hitl\": false}\n",
		"allow with reasons":   "package surya.authz\nimport rego.v1\ndecision := {\"allow\": true, \"requires_hitl\": false, \"deny\": [\"x\"]}\n",
		"runtime error":        "package surya.authz\nimport rego.v1\ndecision := {\"allow\": to_number(\"x\") > 0, \"requires_hitl\": false}\n",
		"multiple expressions": "package surya.authz\nimport rego.v1\ndecision := {\"allow\": true, \"requires_hitl\": false, \"deny\": []}\n",
	}
	for name, m := range modules {
		a, err := newWithModule(context.Background(), m)
		if err != nil {
			t.Fatalf("%s: compile: %v", name, err)
		}
		if name == "multiple expressions" {
			d, err := parse(rego.ResultSet{{Expressions: []*rego.ExpressionValue{{}, {}}}})
			if err == nil || d.Allow {
				t.Errorf("%s: must fail closed", name)
			}
			continue
		}
		if d, err := a.Authorize(ctx, "agent.read", res("dev")); err == nil || d.Allow {
			t.Errorf("%s: must fail closed, got %+v", name, d)
		}
	}
	if _, err := newWithModule(context.Background(), "package"); err == nil {
		t.Error("invalid module must not compile")
	}
}
