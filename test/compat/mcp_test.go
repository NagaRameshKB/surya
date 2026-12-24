//go:build compat

package compat

import (
	"bytes"
	"context"
	"encoding/json"
	"fmt"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"testing"

	"github.com/NagaRameshKB/surya/internal/mcpgw"
)

// The columns of the MCP matrix.
const (
	mcpDiscovery = "Discovery"
	mcpRead      = "Read call"
	mcpWrite     = "Approved write"
	mcpBadArgs   = "Bad arguments"
	mcpAudit     = "Audit trail"
)

type manifestFile struct {
	Tools []map[string]any `json:"tools"`
}

func (m mcpServer) manifestPath() string { return filepath.Join("manifests", m.key+".json") }

func (m mcpServer) manifests() (file manifestFile, err error) {
	raw, err := os.ReadFile(m.manifestPath())
	if err != nil {
		return file, err
	}
	return file, json.Unmarshal(raw, &file)
}

// TestMCPServers runs every server of the catalogue behind surya-agentgw.
func TestMCPServers(t *testing.T) {
	dir := os.Getenv("COMPAT_SERVERS")
	if dir == "" {
		t.Fatal("set COMPAT_SERVERS to a directory filled by scripts/compat-servers.sh")
	}
	page := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path != "/page" {
			http.NotFound(w, r)
			return
		}
		w.Header().Set("Content-Type", "text/html")
		fmt.Fprint(w, `<!doctype html><title>Compatibility page</title><h1>Compatibility page</h1><p>surya-compat</p>`)
	}))
	t.Cleanup(page.Close)
	s := newStack(t)
	rep := newReport("mcp", mcpDiscovery, mcpRead, mcpWrite, mcpBadArgs, mcpAudit)
	for _, m := range catalog {
		v, err := m.version(dir)
		w := rep.add(m.title, v)
		if err != nil {
			t.Errorf("%s: %v", m.key, err)
			w.skip(failed, "not installed", mcpDiscovery)
			continue
		}
		t.Run(m.key, func(t *testing.T) {
			m.test(t, s, w, m.behindGateway(t, s), &serverEnv{dir: dir, work: t.TempDir(), page: page.URL + "/page"})
		})
	}
	rep.write(t)
}

// behindGateway starts a surya-agentgw for this server alone. The gateway caches the environment's
// mcp_endpoints (envmgr.ProfileTTL), and a server's URL is only known and allowed once it runs:
// one gateway for all servers would refuse every server after the first until its cache expired.
func (m mcpServer) behindGateway(t *testing.T, s *stack) mcpClient {
	t.Helper()
	line := "  - {name: " + m.key + ", credential: none"
	if m.protocol != "" {
		line += `, protocol: "` + m.protocol + `"`
	}
	trust := httptest.NewTLSServer(http.NotFoundHandler()) // every httptest server has this certificate
	t.Cleanup(trust.Close)
	return mcpClient{s: s, url: s.agentGateway([]string{line + "}\n"}, trust.Client()), server: m.key}
}

func (m mcpServer) test(t *testing.T, s *stack, w *row, c mcpClient, e *serverEnv) {
	token := ""
	if m.tokenEnv != "" {
		if token = os.Getenv(m.tokenEnv); token == "" {
			w.skip(notRun, "no token", w.checks()...)
			t.Skipf("%s is not set", m.tokenEnv)
		}
	}
	var f *front
	w.run(t, mcpDiscovery, func() error {
		if m.setup != nil {
			if err := m.setup(e); err != nil {
				return err
			}
		}
		origin, err := m.launch(t, e)
		if err != nil {
			return err
		}
		if f, err = newFront(t, origin, token); err != nil {
			return err
		}
		return m.discover(t, s, c, f)
	})
	if t.Failed() {
		return // the other checks stay "not run"
	}
	if len(m.reads) == 0 {
		w.skip(notApply, "the server has no read-only tool in this suite", mcpRead)
	} else {
		w.run(t, mcpRead, func() error {
			for _, r := range m.reads {
				got, err := c.do("tools/call", r.tool, r.args(e), "")
				if err == nil {
					err = got.ok()
				}
				if err == nil && r.want != nil {
					err = r.want(e, string(got.Result.Content))
				}
				if err != nil {
					return fmt.Errorf("%s: %w", r.tool, err)
				}
			}
			return nil
		})
	}
	if m.write == nil {
		w.skip(notApply, m.noWrite, mcpWrite)
	} else {
		w.run(t, mcpWrite, func() error {
			got, err := c.gated(m.write.tool, m.write.args(e), f.forwarded)
			if err == nil && m.write.want != nil {
				err = m.write.want(e, string(got.Result.Content))
			}
			return err
		})
	}
	w.run(t, mcpBadArgs, func() error { return m.refusesBadArguments(c, f) })
	w.run(t, mcpAudit, func() error { return s.audited(m.key, f.forwarded()) })
}

// discover registers the reviewed manifests, then lists the tools. Listing runs the gateway's
// drift check: a tool that is no longer what we reviewed is quarantined and not listed.
func (m mcpServer) discover(t *testing.T, s *stack, c mcpClient, f *front) error {
	file, err := m.manifests()
	if err != nil {
		return err
	}
	if os.Getenv("COMPAT_UPDATE") == "1" {
		if err := m.updateSchemas(&file, f); err != nil {
			return err
		}
	}
	for _, tool := range file.Tools {
		tool["apiVersion"], tool["kind"], tool["server"] = "surya.dev/v1", "ToolManifest", f.URL+m.path
		if err := s.register(tool); err != nil {
			return fmt.Errorf("register %v: %w", tool["name"], err)
		}
	}
	got, err := c.do("tools/list", "", nil, "")
	if err != nil {
		return err
	}
	if got.Error != nil {
		return got.ok()
	}
	if len(got.Result.Tools) != len(file.Tools) {
		if seen, err := m.observe(f); err == nil {
			raw, _ := json.Marshal(seen)
			t.Logf("%s now lists: %s", m.key, raw)
		}
		return fmt.Errorf("%d of %d tools listed; quarantined: %s", len(got.Result.Tools), len(file.Tools), s.quarantined(m.key))
	}
	// The drift check only warns when the server cannot be reached, so prove that it was.
	_, err = m.observe(f)
	return err
}

type observed struct {
	Name        string         `json:"name"`
	InputSchema map[string]any `json:"inputSchema"`
}

func (m mcpServer) observe(f *front) (map[string]map[string]any, error) {
	raw, err := (&mcpgw.Upstream{Client: f.Client()}).Do(context.Background(),
		mcpgw.UpstreamCall{URL: f.URL + m.path, Method: "tools/list", Protocol: m.protocol})
	if err != nil {
		return nil, fmt.Errorf("the server did not list its tools: %w", err)
	}
	var res struct {
		Tools []observed `json:"tools"`
	}
	if err := json.Unmarshal(raw, &res); err != nil {
		return nil, err
	}
	out := map[string]map[string]any{}
	for _, o := range res.Tools {
		out[m.key+"/"+o.Name] = o.InputSchema
	}
	return out, nil
}

// updateSchemas rewrites the input schemas of the committed manifests from the running server
// (COMPAT_UPDATE=1, after a version bump). Names and risk levels stay ours; review the diff.
func (m mcpServer) updateSchemas(file *manifestFile, f *front) error {
	seen, err := m.observe(f)
	if err != nil {
		return err
	}
	for _, tool := range file.Tools {
		schema, ok := seen[tool["name"].(string)]
		if !ok {
			return fmt.Errorf("the server no longer has %v", tool["name"])
		}
		tool["input_schema"] = schema
	}
	var b bytes.Buffer
	enc := json.NewEncoder(&b)
	enc.SetEscapeHTML(false)
	enc.SetIndent("", "  ")
	if err := enc.Encode(file); err != nil {
		return err
	}
	return os.WriteFile(m.manifestPath(), b.Bytes(), 0o600)
}

// refusesBadArguments sends an argument the signed schema does not allow. The gateway has to
// refuse it itself: the server never sees the call.
func (m mcpServer) refusesBadArguments(c mcpClient, f *front) error {
	tool := ""
	if m.write != nil {
		tool = m.write.tool
	}
	if len(m.reads) > 0 {
		tool = m.reads[0].tool
	}
	before := f.forwarded()
	got, err := c.do("tools/call", tool, []any{"not", "an", "object"}, "")
	if err != nil {
		return err
	}
	if got.code() != codeInvalidParams {
		return fmt.Errorf("answered code %d, not %d", got.code(), codeInvalidParams)
	}
	if f.forwarded() != before {
		return fmt.Errorf("the call reached the server")
	}
	return nil
}
