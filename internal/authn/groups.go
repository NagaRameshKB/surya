package authn

import (
	"errors"
	"fmt"
	"strings"

	"github.com/NagaRameshKB/surya/internal/tenancy"
)

// GroupClaims maps prefixed groups to the principal (docs/design/quickstart.md, section 7):
// "<prefix>tenant:<uuid>", "<prefix>env:<uuid>", "<prefix>env-kind:<kind>" and
// "<prefix>role:<role>". It fails closed: exactly one tenant, environment and kind, and a
// token that also carries the native claims is refused, so there is never a choice between
// two sources. Unprefixed groups are ignored.
type GroupClaims struct {
	Prefix string `json:"prefix"` // e.g. "surya:"
	Claim  string `json:"claim"`  // default "groups"
}

var errGroups = errors.New("groups do not name exactly one tenant, environment and environment kind")

func (g GroupClaims) apply(claims map[string]any, p *tenancy.Principal, cfg Config) error {
	if g.Prefix == "" {
		return errors.New("claims_from_groups needs a prefix")
	}
	for _, k := range []string{cfg.TenantClaim, cfg.EnvClaim, cfg.EnvKindClaim, cfg.RolesClaim} {
		if _, ok := claims[k]; ok {
			return fmt.Errorf("token has both groups and the %s claim", k)
		}
	}
	claim := g.Claim
	if claim == "" {
		claim = "groups"
	}
	single := map[string][]string{}
	var roles []string
	for _, grp := range strs(claims, claim) {
		rest, ok := strings.CutPrefix(grp, g.Prefix)
		if !ok {
			continue
		}
		kind, val, ok := strings.Cut(rest, ":")
		if !ok || val == "" {
			return fmt.Errorf("malformed group %q", grp)
		}
		switch kind {
		case "tenant", "env", "env-kind":
			single[kind] = append(single[kind], val)
		case "role":
			roles = append(roles, val)
		default:
			return fmt.Errorf("unknown group kind %q", kind)
		}
	}
	for _, k := range []string{"tenant", "env", "env-kind"} {
		if len(single[k]) != 1 {
			return errGroups
		}
	}
	p.TenantID, p.EnvironmentID, p.EnvKind, p.Roles = single["tenant"][0], single["env"][0], single["env-kind"][0], roles
	return nil
}
