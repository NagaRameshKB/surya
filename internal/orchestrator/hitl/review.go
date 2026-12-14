package hitl

import (
	"context"
	"encoding/json"

	"github.com/NagaRameshKB/surya/internal/authz"
	"github.com/NagaRameshKB/surya/internal/tenancy"
)

// reviewArgs is what is kept for reviewers: the canonical arguments themselves, so two calls
// that differ only in a recipient, an account or an address never look the same. Arguments
// that are not a JSON object are not kept (the preview shows {}). A call whose arguments are
// too large to show is refused rather than approved on a partial view.
func reviewArgs(args []byte) (*string, error) {
	var m map[string]any
	if len(args) == 0 || json.Unmarshal(args, &m) != nil || m == nil {
		return nil, nil
	}
	if len(args) > MaxPreview {
		return nil, ErrTooLarge
	}
	s := string(args)
	return &s, nil
}

// reveal replaces the redacted preview with the exact arguments when the caller may decide
// approvals in this environment (hitl.decide: a reviewer role, MFA in prod). Anyone else,
// and every caller when the policy cannot be evaluated, keeps the redacted preview.
func (s *Store) reveal(ctx context.Context, list []Approval) {
	if len(list) == 0 || s.Authz == nil {
		return
	}
	p, err := tenancy.From(ctx)
	if err != nil {
		return
	}
	d, err := s.Authz.Decide(ctx, "hitl.decide", authz.Resource{
		TenantID: p.TenantID, EnvironmentID: p.EnvironmentID, EnvKind: p.EnvKind,
	})
	if err != nil || !d.Allow {
		return
	}
	for i := range list {
		if list[i].full != "" {
			list[i].Args, list[i].ArgsRedacted = json.RawMessage(list[i].full), false
		}
	}
}

// canRead allows the approvals inbox only to principals granted hitl.read (reviewers,
// operators, tenant admins): pending calls and their arguments are not for every viewer.
func (s *Store) canRead(ctx context.Context) error {
	p, err := tenancy.From(ctx)
	if err != nil || s.Authz == nil {
		return ErrForbidden
	}
	d, err := s.Authz.Decide(ctx, "hitl.read", authz.Resource{
		TenantID: p.TenantID, EnvironmentID: p.EnvironmentID, EnvKind: p.EnvKind,
	})
	if err != nil || !d.Allow {
		return ErrForbidden
	}
	return nil
}
