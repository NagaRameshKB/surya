package mcpgw

import (
	"context"
	"encoding/json"

	"github.com/NagaRameshKB/surya/internal/registry/tools"
)

// reconcile compares the upstream server's own tools/list with the signed registry and
// quarantines every tool whose annotations or schema disagree (invariant 5, threat T2).
// Upstream failures are logged and ignored: the registry view stays authoritative.
// ts are the server's tools the environment may reach. It returns the names it quarantined.
func (g *Gateway) reconcile(ctx context.Context, server string, ts []tools.Tool) map[string]bool {
	if len(ts) == 0 {
		return nil
	}
	bearer, release, err := g.credential(ctx, server, "reconcile-"+newID(), server+"/tools/list", ts[0].ServerURL)
	if err != nil {
		g.log().Warn("drift check skipped", "server", server, "err", err.Error())
		return nil
	}
	defer release()
	raw, err := g.Upstream.Do(ctx, UpstreamCall{URL: ts[0].ServerURL, Bearer: bearer, Method: "tools/list", Protocol: g.Protocols[server]})
	if err != nil {
		g.log().Warn("drift check skipped", "server", server, "err", err.Error())
		return nil
	}
	var res struct {
		Tools []struct {
			Name        string          `json:"name"`
			InputSchema json.RawMessage `json:"inputSchema"`
			Annotations struct {
				ReadOnlyHint    *bool `json:"readOnlyHint"`
				DestructiveHint *bool `json:"destructiveHint"`
			} `json:"annotations"`
		} `json:"tools"`
	}
	if json.Unmarshal(raw, &res) != nil {
		return nil
	}
	quarantined, byName := map[string]bool{}, map[string]tools.Tool{}
	for _, t := range ts {
		byName[shortName(t.Name)] = t
	}
	for _, o := range res.Tools {
		t, ok := byName[o.Name]
		if !ok {
			continue // unregistered upstream tools are simply invisible
		}
		reasons := tools.Drift(t, tools.Observed{
			ReadOnlyHint:    o.Annotations.ReadOnlyHint,
			DestructiveHint: o.Annotations.DestructiveHint, InputSchema: o.InputSchema,
		})
		if len(reasons) == 0 {
			continue
		}
		quarantined[t.Name] = true // not offered, even if it cannot be stored
		if err := g.Registry.Quarantine(ctx, t.Name, reasons); err != nil {
			g.log().Error("quarantine failed", "tool", t.Name, "err", err.Error())
		} else {
			g.log().Warn("tool quarantined", "tool", t.Name, "reasons", reasons)
		}
	}
	return quarantined
}
