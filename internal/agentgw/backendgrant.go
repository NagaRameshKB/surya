package agentgw

import (
	"errors"
	"fmt"
	"slices"
)

// BackendGrant lets one tenant's environments use a platform secret backend: by environment
// name, or "*" for every environment of that tenant (GHSA-f9vc).
type BackendGrant struct {
	Tenant       string   `json:"tenant"`
	Environments []string `json:"environments"`
}

// errBackendNotGranted is returned for a backend the caller's tenant/environment may not use.
var errBackendNotGranted = errors.New("agentgw: secret backend not granted to this environment")

// backendGrants maps backend name -> grants. A name that is not a configured backend has no
// entry: using it is harmless (no lease can be issued from it), so it is not refused here.
type backendGrants map[string][]BackendGrant

func grantsOf(cfg Config) backendGrants {
	g := backendGrants{}
	for _, b := range cfg.SecretBackends {
		g[b.Name] = b.Allow
	}
	return g
}

// check reports whether environment envName of tenant may use backend. A configured backend
// with no matching grant is refused: there is no implicit sharing across tenants.
func (g backendGrants) check(tenantID, envName, backend string) error {
	grants, configured := g[backend]
	if !configured {
		return nil
	}
	for _, gr := range grants {
		if gr.Tenant == tenantID && (slices.Contains(gr.Environments, "*") || slices.Contains(gr.Environments, envName)) {
			return nil
		}
	}
	return fmt.Errorf("%w: %q", errBackendNotGranted, backend)
}
