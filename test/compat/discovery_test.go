//go:build compat

package compat

import (
	"encoding/json"
	"fmt"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
)

// TestSelfCheckDiscovery lists the tools of every catalogued server, one after the other as the
// nightly run does, with a stand-in that offers exactly the reviewed manifests. It fails when the
// gateway refuses a server for a reason that has nothing to do with the server.
func TestSelfCheckDiscovery(t *testing.T) {
	s := newStack(t)
	for _, m := range catalog {
		m.protocol = "" // the stand-in speaks the current MCP revision
		t.Run(m.key, func(t *testing.T) {
			file, err := m.manifests()
			if err != nil {
				t.Fatal(err)
			}
			f, err := newFront(t, listsTools(t, m.key, file), "")
			if err != nil {
				t.Fatal(err)
			}
			if err := m.discover(t, s, m.behindGateway(t, s), f); err != nil {
				t.Fatal(err)
			}
		})
	}
}

// listsTools serves tools/list with the tools of a manifest file and returns its origin.
func listsTools(t *testing.T, key string, file manifestFile) string {
	t.Helper()
	var offered []map[string]any
	for _, tool := range file.Tools {
		offered = append(offered, map[string]any{
			"name": strings.TrimPrefix(tool["name"].(string), key+"/"), "inputSchema": tool["input_schema"],
		})
	}
	raw, err := json.Marshal(offered)
	if err != nil {
		t.Fatal(err)
	}
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		var req struct {
			ID json.RawMessage `json:"id"`
		}
		_ = json.NewDecoder(r.Body).Decode(&req)
		w.Header().Set("Content-Type", "application/json")
		fmt.Fprintf(w, `{"jsonrpc":"2.0","id":%s,"result":{"resultType":"complete","tools":%s}}`, req.ID, raw)
	}))
	t.Cleanup(srv.Close)
	return srv.URL
}
