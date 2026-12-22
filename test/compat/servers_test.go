//go:build compat

package compat

import (
	"encoding/json"
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
)

// step is one tool call: its arguments, and an optional check of its effect.
type step struct {
	tool string
	args func(e *serverEnv) any
	want func(e *serverEnv, content string) error
}

// mcpServer is one third-party server of the suite. Its reviewed tool manifests are in
// manifests/<key>.json, its pinned version in servers/.
type mcpServer struct {
	key, title string
	version    func(dir string) (string, error)
	command    func(e *serverEnv) []string
	env        func(e *serverEnv) []string
	setup      func(e *serverEnv) error
	path       string // of the MCP endpoint
	remote     string // origin of a hosted server; no command then
	protocol   string // mcp_servers[].protocol, for a server older than MCP 2026-07-28
	tokenEnv   string // variable with the bearer token the server needs, added by the proxy
	reads      []step
	write      *step
	noWrite    string // why there is no gated write
}

// serverEnv is what a running server and its steps know.
type serverEnv struct {
	dir  string // scripts/compat-servers.sh installed the servers here
	work string // the server's own scratch directory
	port string
	page string // a small web page on this machine
}

func npmVersion(pkg string) func(string) (string, error) {
	return func(dir string) (string, error) {
		raw, err := os.ReadFile(filepath.Join(dir, "npm", "node_modules", pkg, "package.json"))
		if err != nil {
			return "", err
		}
		var p struct{ Version string }
		err = json.Unmarshal(raw, &p)
		return p.Version, err
	}
}

func pyVersion(pkg string) func(string) (string, error) {
	return func(dir string) (string, error) {
		m, _ := filepath.Glob(filepath.Join(dir, "py", "lib", "python3*", "site-packages", pkg+"-*.dist-info"))
		if len(m) != 1 {
			return "", fmt.Errorf("%s is not installed", pkg)
		}
		return strings.TrimSuffix(strings.TrimPrefix(filepath.Base(m[0]), pkg+"-"), ".dist-info"), nil
	}
}

func goVersion(module, binary string) func(string) (string, error) {
	return func(dir string) (string, error) {
		out, err := exec.Command("go", "version", "-m", filepath.Join(dir, binary)).Output()
		if err != nil {
			return "", err
		}
		for _, l := range strings.Split(string(out), "\n") {
			if f := strings.Fields(l); len(f) >= 3 && f[0] == "mod" && f[1] == module {
				return strings.TrimPrefix(f[2], "v"), nil
			}
		}
		return "", fmt.Errorf("%s has no version of %s", binary, module)
	}
}

func fixed(v string) func(string) (string, error) {
	return func(string) (string, error) { return v, nil }
}

func node(pkg, script string, args ...string) func(*serverEnv) []string {
	return func(e *serverEnv) []string {
		return e.expand(append([]string{"node", filepath.Join(e.dir, "npm", "node_modules", pkg, script)}, args...))
	}
}

func python(bin string, args ...string) func(*serverEnv) []string {
	return func(e *serverEnv) []string {
		return e.expand(append([]string{filepath.Join(e.dir, "py", "bin", bin), "--transport", "streamable-http"}, args...))
	}
}

func (e *serverEnv) expand(args []string) []string {
	r := strings.NewReplacer("{port}", e.port, "{work}", e.work, "{dir}", e.dir)
	for i := range args {
		args[i] = r.Replace(args[i])
	}
	return args
}

func portEnv(extra ...string) func(*serverEnv) []string {
	return func(e *serverEnv) []string {
		return e.expand(append([]string{"HOST=127.0.0.1", "PORT={port}"}, extra...))
	}
}

func args(kv map[string]any) func(*serverEnv) any {
	return func(*serverEnv) any { return kv }
}

func contains(s string) func(*serverEnv, string) error {
	return func(_ *serverEnv, content string) error {
		if !strings.Contains(content, s) {
			return fmt.Errorf("the result does not contain %q", s)
		}
		return nil
	}
}
