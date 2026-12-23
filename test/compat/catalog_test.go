//go:build compat

package compat

import (
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
)

const readOnly = "the server has read-only tools"

// catalog lists the third-party servers. Which tool is a write is our decision
// (manifests/<key>.json), not the server's.
var catalog = []mcpServer{
	{
		key: "everything", title: "Everything (reference server)", path: "/mcp",
		version: npmVersion("@modelcontextprotocol/server-everything"),
		command: node("@modelcontextprotocol/server-everything", "dist/index.js", "streamableHttp"), env: portEnv(),
		reads: []step{
			{tool: "echo", args: args(map[string]any{"message": "surya-compat"}), want: contains("surya-compat")},
			// The server refuses this call unless the gateway sets Mcp-Param-Region.
			{tool: "get-header-params", args: args(map[string]any{"region": "eu-west"}), want: contains("eu-west")},
		},
		write: &step{tool: "trigger-event", args: args(map[string]any{"message": "surya-compat"})},
	},
	{
		key: "filesystem", title: "Filesystem", path: "/mcp",
		version: npmVersion("@modelcontextprotocol/server-filesystem"),
		command: node("@modelcontextprotocol/server-filesystem", "dist/index.js", "--transport", "streamable-http", "{work}"), env: portEnv(),
		setup: func(e *serverEnv) error {
			return os.WriteFile(filepath.Join(e.work, "in.txt"), []byte("surya-compat"), 0o600)
		},
		reads: []step{{tool: "read_text_file", args: inWork("in.txt", nil), want: contains("surya-compat")}},
		write: &step{
			tool: "write_file", args: inWork("out.txt", map[string]any{"content": "approved"}),
			want: func(e *serverEnv, _ string) error {
				raw, err := os.ReadFile(filepath.Join(e.work, "out.txt"))
				if err != nil || string(raw) != "approved" {
					return fmt.Errorf("the approved file was not written")
				}
				return nil
			},
		},
	},
	{
		key: "memory", title: "Memory", path: "/mcp",
		version: npmVersion("@modelcontextprotocol/server-memory"),
		command: node("@modelcontextprotocol/server-memory", "dist/index.js", "--transport", "streamable-http"),
		env:     portEnv("MEMORY_FILE_PATH={work}/memory.jsonl"),
		reads:   []step{{tool: "read_graph", args: args(map[string]any{})}},
		write: &step{
			tool: "create_entities",
			args: args(map[string]any{"entities": []any{map[string]any{
				"name": "surya-compat", "entityType": "test", "observations": []any{"approved"},
			}}}),
			want: func(e *serverEnv, _ string) error {
				raw, err := os.ReadFile(filepath.Join(e.work, "memory.jsonl"))
				if err != nil || strings.Count(string(raw), "surya-compat") != 1 {
					return fmt.Errorf("the approved entity was not stored once")
				}
				return nil
			},
		},
	},
	{
		key: "sequential-thinking", title: "Sequential Thinking", path: "/mcp",
		version: npmVersion("@modelcontextprotocol/server-sequential-thinking"),
		command: node("@modelcontextprotocol/server-sequential-thinking", "dist/index.js", "--transport", "streamable-http"), env: portEnv(),
		write: &step{
			tool: "sequentialthinking",
			args: args(map[string]any{"thought": "check", "nextThoughtNeeded": false, "thoughtNumber": 1, "totalThoughts": 1}),
		},
	},
	{
		key: "git", title: "Git", path: "/mcp", version: pyVersion("mcp_server_git"),
		command: python("mcp-server-git", "--repository", "{work}"), env: portEnv(),
		setup: gitRepo,
		reads: []step{{tool: "git_status", args: repo(nil), want: contains("main")}},
		write: &step{
			tool: "git_create_branch", args: repo(map[string]any{"branch_name": "approved"}),
			want: func(e *serverEnv, _ string) error {
				if out, err := exec.Command("git", "-C", e.work, "rev-parse", "--verify", "approved").CombinedOutput(); err != nil {
					return fmt.Errorf("the approved branch does not exist: %s", out)
				}
				return nil
			},
		},
	},
	{
		key: "fetch", title: "Fetch", path: "/mcp", version: pyVersion("mcp_server_fetch"),
		command: python("mcp-server-fetch", "--allow-private-ips", "--no-readability-js"), env: portEnv(),
		reads: []step{{
			tool: "fetch", args: func(e *serverEnv) any { return map[string]any{"url": e.page} },
			want: contains("surya-compat"),
		}},
		noWrite: readOnly,
	},
	{
		key: "time", title: "Time", path: "/mcp", version: pyVersion("mcp_server_time"),
		command: python("mcp-server-time", "--local-timezone", "UTC"), env: portEnv(),
		reads:   []step{{tool: "get_current_time", args: args(map[string]any{"timezone": "Europe/Berlin"}), want: contains("Europe/Berlin")}},
		noWrite: readOnly,
	},
	{
		key: "github", title: "GitHub", path: "/", tokenEnv: "COMPAT_GITHUB_TOKEN",
		version: goVersion("github.com/github/github-mcp-server", "github-mcp-server"),
		command: func(e *serverEnv) []string {
			return e.expand([]string{"{dir}/github-mcp-server", "http", "--listen-host", "127.0.0.1", "--port", "{port}", "--read-only"})
		},
		// Not get_file_contents: 1.14.0 refuses files of a repository with SHA-256 object ids.
		reads: []step{{
			tool: "list_branches",
			args: args(map[string]any{"owner": "NagaRameshKB", "repo": "surya", "perPage": 5}),
			want: contains("name"),
		}},
		noWrite: "run with --read-only",
	},
	{
		key: "playwright", title: "Playwright", path: "/mcp", protocol: "2025-11-25",
		version: npmVersion("@playwright/mcp"), command: playwright,
		write: &step{
			tool: "browser_navigate", args: func(e *serverEnv) any { return map[string]any{"url": e.page} },
			want: contains("Compatibility page"),
		},
	},
	{
		key: "cloudflare-docs", title: "Cloudflare Docs (hosted)", path: "/mcp",
		remote: "https://docs.mcp.cloudflare.com", version: fixed("hosted"),
		reads:   []step{{tool: "search_cloudflare_documentation", args: args(map[string]any{"query": "what is a Worker"})}},
		noWrite: readOnly,
	},
}

func inWork(name string, more map[string]any) func(*serverEnv) any {
	return func(e *serverEnv) any { return merge(map[string]any{"path": filepath.Join(e.work, name)}, more) }
}

func repo(more map[string]any) func(*serverEnv) any {
	return func(e *serverEnv) any { return merge(map[string]any{"repo_path": e.work}, more) }
}

func merge(a, b map[string]any) map[string]any {
	for k, v := range b {
		a[k] = v
	}
	return a
}

func gitRepo(e *serverEnv) error {
	for _, a := range [][]string{
		{"init", "-q", "-b", "main"},
		{"-c", "user.name=compat", "-c", "user.email=compat@example.invalid", "-c", "commit.gpgsign=false", "commit", "-q", "--allow-empty", "-m", "first"},
	} {
		if out, err := exec.Command("git", append([]string{"-C", e.work}, a...)...).CombinedOutput(); err != nil {
			return fmt.Errorf("git %s: %s", a[0], out)
		}
	}
	return nil
}

// playwright uses the machine's Chrome, or the browser COMPAT_BROWSER names. The page it opens
// is ours, so the browser's own sandbox, which CI runners do not allow, is not needed.
func playwright(e *serverEnv) []string {
	a := node("@playwright/mcp", "cli.js", "--host", "127.0.0.1", "--port", "{port}", "--headless", "--no-sandbox", "--isolated", "--output-dir", "{work}")(e)
	if b := os.Getenv("COMPAT_BROWSER"); b != "" {
		a = append(a, "--executable-path", b)
	}
	return a
}
