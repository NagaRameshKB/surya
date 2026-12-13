# Compliance Control Map (baseline, M0)

Maps SURYA technical controls to ISO/IEC 27001:2022 Annex A, SOC 2 (2017 TSC, rev. 2022),
GDPR and India DPDP Act 2023 / DPDP Rules 2025. This is an engineering alignment map, not a
certification claim. Evidence column names the test or artefact that proves the control.

| Control | ISO 27001 A. | SOC 2 | GDPR | DPDP | Evidence (milestone) |
|---|---|---|---|---|---|
| Tenant isolation (FORCE RLS, partitioned caches/prefixes) | 8.3, 8.22 | CC6.1 | Art. 25, 32 | s.8(5) | RLS suite (M1), cache isolation tests (M2) |
| OIDC SSO, RBAC+ABAC, step-up for privileged ops | 5.15, 5.17, 8.5 | CC6.1–6.3 | Art. 32 | s.8(5) | authz policy tests (M1) |
| Short-lived dynamic secrets, no static creds | 8.2, 8.5, 5.17 | CC6.1, CC6.6 | Art. 32 | s.8(5) | lease TTL tests (M1) |
| Hash-chained append-only audit ledger | 8.15, 8.17 | CC7.2, CC4.1 | Art. 5(2), 30 | s.8(4) | `surya audit verify` + `test/rls` audit cases (M1, done) |
| PII redaction in traces / CoT | 8.11, 5.34 | C1.1, P4.1 | Art. 5(1)(c), 25 | s.8(7) | redaction tests (M2) |
| Retention + crypto-erasure (per-tenant DEK destroy) | 8.10, 5.33 | C1.2, P4.2 | Art. 17 | s.8(7), s.12 | erasure test (M2, with PII redaction; moved from M1) |
| Kill switch, governor, incident response | 5.24–5.26, 8.16 | CC7.3–7.5 | Art. 33 | s.8(6) | latency benchmark (M4) |
| Change mgmt: Git, CODEOWNERS, signed promotion, rollback | 8.32, 8.25 | CC8.1 | Art. 25 | — | promotion tests (M5); CODEOWNERS (M0) |
| Secure SDLC: SAST, DAST, SCA, secrets, SBOM, license gate | 8.25–8.29, 5.21 | CC7.1, CC8.1 | Art. 32 | s.8(5) | `make verify-all` in CI (M0+) |
| Supplier / supply-chain security (pinned tools, SHA Actions) | 5.19–5.23 | CC9.2 | Art. 28 | s.8(2) | tools.lock, Action pin test (M0) |
| Data residency / air-gap deployment | 5.31, 7.x | CC6.4 | Ch. V (Art. 44+) | s.16 | `docs/runbooks/airgap.md`, `deploy/airgap/{bundle,verify}.sh` (M6) |
| HITL approval for write/destructive actions | 5.3 (segregation), 8.32 | CC6.1, CC8.1 | Art. 22 | — | HITL workflow tests (M3) |
