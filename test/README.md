# test/
- `integration/` end-to-end slices (`//go:build integration`) — `make test-int`
- `rls/` PostgreSQL RLS + audit immutability proofs as `surya_app` (`//go:build rls`) — `make test-rls`
- `dast/` ZAP / Nuclei against the running API — `make sec-dast` (from M2)
- `compat/` nightly suite against real model providers and third-party MCP servers (`//go:build compat`),
  `make test-compat-self`, `test-compat-llm`, `test-compat-mcp` ([runbook](../docs/runbooks/compatibility.md))
- `bench/` latency benchmarks (kill switch < 100 ms) — M4
