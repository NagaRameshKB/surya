# test/
- `integration/` testcontainers-go suites (`//go:build integration`) — `make test-int`
- `rls/` PostgreSQL RLS proofs as a non-superuser app role — `make test-rls`
- `dast/` ZAP / Nuclei configs against the running API — `make sec-dast`
- `bench/` vegeta/ghz latency benchmarks (kill switch < 100 ms) — M4
Each `make` target reports `PENDING(Mx)` until its suite exists; it never passes silently.
