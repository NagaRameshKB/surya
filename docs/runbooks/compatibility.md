# Compatibility suite

`.github/workflows/compat.yml` runs SURYA every night (02:43 UTC, `main` only) against real model
providers and ten third-party MCP servers. It publishes the matrix to the branch
[`compat-results`](https://github.com/NagaRameshKB/surya/tree/compat-results), which the README
shows, and files failures as one issue labelled `compat`.
Design: [compatibility-suite.md](../design/compatibility-suite.md).

## Set up the provider keys (once)

1. In the repository: **Settings > Environments > New environment**, name `compat`.
2. Under **Deployment branches and tags** choose *Selected branches and tags* and add `main`. Do
   not add a required reviewer: the nightly run would wait for one.
3. Add the **environment secrets** `OPENAI_API_KEY`, `GEMINI_API_KEY` and `ANTHROPIC_API_KEY`. Use
   keys made for this suite only. Never store them as repository secrets, which every workflow
   can read.
4. Set a monthly cap of $20 in each provider's console.
5. Start the first run: **Actions > compat > Run workflow**.

A provider without a key shows "not run". The other rows do not depend on it.

## What a run may spend

| Limit | Where |
|---|---|
| 25 requests per model, at most 1,024 output tokens each | `test/compat/guard_test.go`, `llm_test.go` |
| $0.20 per provider and run, refused by SURYA's own budget ledger | `Budget` in `test/compat/providers_test.go` |
| $20 a month | the cap in each provider's console |

A normal run sends about 11 requests to each provider.

## Read the matrix

| Status | Meaning |
|---|---|
| pass | the check passed the first time |
| pass (retry) | the provider answered 429 or 5xx once and the repeated request passed |
| FAIL | the check failed; the notes under the table say why |
| not run | no key, no token, or an earlier check of the row failed. Not a pass |
| n/a | the check does not apply, for example a write call on a read-only server |

The suite marks every model as `injection_hardened`, because SURYA sends tool results only to
such models. This is for testing. The matrix is **not** a statement about a model's security, and
your own configuration should not copy the flag.

## When a check fails

1. Open the run linked in the issue. The job log has the server's own output.
2. Repeat the check locally (below).
3. Provider answers 4xx: compare the model's options in `providers_test.go` with the provider's
   documentation. A new restriction usually needs a gateway option (`max_tokens_field`, `effort`,
   `tool_call_signatures`, `thinking`).
4. "tools listed; quarantined": the server changed a tool. See the next section.
5. Fix it by pull request and close the issue once a nightly run passes. The suite never closes
   it, and comments on it for as long as it is open.

## When an MCP server changes a tool

Dependabot bumps the servers in `test/compat/servers/`. A pull request does not run them, so the
next nightly run fails the drift check if a bump changed a tool we use. That is what an operator
would see. To accept the change:

```sh
scripts/compat-servers.sh /tmp/compat-servers
COMPAT_UPDATE=1 COMPAT_SERVERS=/tmp/compat-servers make test-compat-mcp
git diff test/compat/manifests/
```

`COMPAT_UPDATE=1` rewrites only the input schemas. Read the diff and decide whether `access_mode`,
`destructive` and `requires_hitl` are still right: they are our decision, never the server's.

## Run it locally

```sh
make test-compat-self      # the suite checks itself; no keys, no network; also in verify-all
make test-compat-llm       # needs keys in your shell; costs a few cents; COMPAT_PROVIDERS=hosted, ollama or vllm
scripts/compat-ollama.sh   # local model in Docker, then COMPAT_OLLAMA_URL=http://127.0.0.1:11434/v1
scripts/compat-vllm.sh     # vLLM on the CPU in Docker (13 GB of disk), then COMPAT_VLLM_URL=http://127.0.0.1:8000/v1
scripts/compat-servers.sh /tmp/compat-servers   # needs Node 24, Python 3.12, Go
COMPAT_SERVERS=/tmp/compat-servers make test-compat-mcp
```

`COMPAT_GITHUB_TOKEN` enables the GitHub row (read access to this repository is enough).
`COMPAT_BROWSER` names a Chrome or Chromium binary for Playwright. `COMPAT_RESULTS` names a
directory for the result files; `scripts/compat-report.sh <results> <out>` makes the matrix.

## vLLM

vLLM runs without a GPU, in its own CPU image, on the same free GitHub runner size (4 CPUs, 16 GB)
as the other jobs. It starts in 2 to 4 minutes. Runners
have different CPUs: without AVX-512 the script uses float32, because bfloat16 is then very slow. This shows
that SURYA and vLLM work together; it says nothing about speed or about large models. The image is
pinned in `test/compat/servers/vllm/Dockerfile` (Dependabot bumps it) and the model by digest in
`scripts/compat-vllm.sh`. For your own model, start vLLM with `--enable-auto-tool-choice` and the
`--tool-call-parser` that fits it, or tool calls come back as text.

## Add a provider or a server

- **Provider:** one entry in `providers` (`providers_test.go`), its secret in the environment
  `compat`, and one `env` line in the job `providers`.
- **MCP server:** pin it in `test/compat/servers/`, add an entry to `catalog_test.go` and its
  reviewed tools to `test/compat/manifests/<key>.json`. `make test-compat-self` checks that they agree.

These servers never ship with SURYA. They are therefore outside the SBOM and the licence gate, and
their CVEs do not block pull requests; the daily security scan reports them (`make sec-vuln-compat`).
