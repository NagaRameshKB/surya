# test/
- `integration/` end-to-end slices (`//go:build integration`) — `make test-int`
- `rls/` PostgreSQL RLS + audit immutability proofs as `surya_app` (`//go:build rls`) — `make test-rls`
- `dast/` ZAP / Nuclei against the running API — `make sec-dast` (from M2)
- `bench/` latency benchmarks (kill switch < 100 ms) — M4
