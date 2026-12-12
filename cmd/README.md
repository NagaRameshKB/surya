# cmd/
Service entrypoints (M1+): `surya-api` (Connect API), `surya-worker` (Temporal workers), `surya-gw` (LLM/MCP/A2A data-plane gateways), `surya` (CLI incl. `surya audit verify`). Thin `main` packages only; logic lives in `internal/`.
