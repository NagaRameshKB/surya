# Design: close the known correctness gaps (OSS-08)

Issue: [#45](https://github.com/NagaRameshKB/surya/issues/45). Requirement:
[OSS-08](../requirements/oss-adoption.md#oss-08-close-the-known-correctness-gaps). Plan:
[v0.2-plan.md](../requirements/v0.2-plan.md). Status: proposed; the PR review is the approval
gate (Rule 22). No code until it is approved.

## Problem

`docs/STATUS.md` lists four gaps an evaluator will find:

1. **Compose model link is plaintext.** Ollama listens on `http://ollama.models.svc:11434`, so
   neither gateway can run `post_quantum_tls: required` for the whole process (it refuses
   `http://` to a non-loopback host, `internal/tlspolicy/transport.go`).
2. **Phone redaction misses unseparated numbers.** The phone rule in
   `internal/telemetry/redact.go` needs separators; `9876543210` passes through.
3. **The secret lease reaper has no caller.** `secrets.Broker.RevokeExpired` exists and is
   unit-tested, but nothing runs it: it needs a principal in one (tenant, environment), and the
   app role cannot list environments with due leases across tenants under RLS.
4. **No out-of-process suite** for the governor, the sandbox or tlspolicy
   (`test/components.json` gaps).

Order (plan, track B): 1 and 2 first, because OSS-01 (#38) edits the same `compose.yaml`; then
the tlspolicy and governor suites; then the reaper and the sandbox suite.

## 1. Compose model link over TLS 1.3 (hybrid)

Ollama has no TLS listener, so a terminator sits in front of it.

**Decision: a first-party relay, `surya tls-relay`, in the existing `surya` image.**

- A subcommand of the operator CLI (`cmd/surya/tlsrelay.go`, logic in
  `internal/tlspolicy/relay.go`): it accepts TLS on `:11443` and copies bytes to one fixed
  loopback upstream (`127.0.0.1:11434`). It is a TCP relay, not an HTTP proxy: it never parses
  or rewrites traffic. The upstream must be a loopback address (checked at start, fail closed).
- Its listener is built by `tlspolicy` in `required` mode: TLS 1.3 only, hybrid groups only
  (X25519MLKEM768, SecP256r1MLKEM768, SecP384r1MLKEM1024). It requires a client certificate
  from the Compose CA (mutual TLS), so only the two gateways can reach the model server.
- Compose runs it in Ollama's network namespace (`network_mode: service:ollama`) and Ollama
  binds to `OLLAMA_HOST=127.0.0.1:11434`. The plaintext hop never leaves that namespace; the
  `models` network only carries TLS.
- `make-pki.sh` issues a server certificate `ollama-tls` (SAN `ollama.models.svc`); the existing
  `surya-gw` and `surya-agentgw` client certificates (clientAuth) are reused.
- Bounds: connection limit, idle and handshake timeouts, no upstream redial loop; a failed
  upstream closes the client connection (the gateway's existing failover and fail-closed path
  takes over).

**Gateway side.** Model entries get an optional `tls` block in `gatewayconfig.v1.json`
(`ca_file`, `cert_file`, `key_file`, same shape and rules as `nats`; additive, so existing
configs stay valid). The model client gets its own `*http.Transport`, hardened by the same
`Mode.HardenTransport`, so the internal CA is trusted for that model only and not added to the
system bundle. Shipped Compose configs move to `https://ollama.models.svc:11443/v1` with this
block, and both gateways move to `post_quantum_tls: required`.

**Known limit: the external IdP.** `required` also applies to OIDC discovery and JWKS. An IdP
that offers only classical groups will be refused. The install runbook gets a step to run
`surya tls check --required https://<issuer>` first; if it fails, the operator keeps
`preferred` and the runbook says which link holds it back. (The OSS-01 quick-start Dex is a Go
server and negotiates hybrid groups by default; this design does not touch Dex.)

**Alternatives rejected.**

| Option | Why not |
|---|---|
| ghostunnel or Caddy image (Apache-2.0) | A new third-party image to pin, scan daily, bump, carry in the air-gap bundle, and check for hybrid groups on every release; group control depends on its build. The relay reuses `tlspolicy`, which is already tested. |
| nginx/envoy | Hybrid groups depend on the OpenSSL/BoringSSL build; more configuration surface than a byte relay. |
| Add the internal CA to the gateways' system bundle | Widens trust for every outbound link; a per-model CA is narrower. |
| Leave Ollama plaintext on an internal network | Keeps `required` impossible, which is the gap. |

**Out of scope.** The Helm chart and `gateway.example.yaml` point at in-cluster model services
the operator runs; the examples get an `https://` note and the relay can be used as a sidecar
there later, but no Helm change here. OSS-01's mock model provider must also be served over TLS
so the quick start keeps `required`; that is OSS-01's design.

## 2. Unseparated phone numbers

Add one digit rule, after the identifier set-aside (so UUIDs and hex digests are never touched):

- `+` followed by 10–13 digits (E.164 without separators);
- 10 digits starting 2–9 (NANP area codes and Indian mobiles start 2–9);
- 11 digits `0` + 2–9 + 9 digits (national trunk prefix).

Numbers starting with `1` and of 10 or 13 digits are left alone on purpose: they are Unix
timestamps in seconds or milliseconds until 2033, and audit payloads carry them. Longer digit
runs stay with the card (Luhn) and Aadhaar (Verhoeff) rules, which run first. A 10-digit
numeric id starting 2–9 will be redacted: a privacy-side false positive, stated in the
redaction docs.

Tests: table cases in `redact_test.go` (the STATUS example, E.164, trunk prefix, a timestamp in
seconds and in milliseconds, a UUID and a SHA-256 digest beside a phone number), and the
red-team corpus gets one log-line case so the out-of-process suite covers it.

## 3. Lease reaper

**Discovery without bypassing RLS.** Migration `0014_lease_reaper.sql`:

- a new `NOLOGIN NOSUPERUSER NOBYPASSRLS` role `surya_reaper`;
- a column-level `SELECT` grant on `secret_leases (tenant_id, environment_id, expires_at,
  revoked_at, backend_revoked_at)` only, and an RLS policy `FOR SELECT TO surya_reaper` that
  matches only due rows (`revoked_at IS NULL AND expires_at <= now()`, or revoked but not
  confirmed at the backend);
- `surya.due_lease_scopes(max int)`, `SECURITY DEFINER`, owned by `surya_reaper`, `SET
  search_path = pg_catalog, surya`, returning distinct `(tenant_id, environment_id, kind)` rows,
  with the environment's kind (a matching column grant and due-only policy on
  `environments (id, tenant_id, kind)`), bounded by `max` (capped at 1000); `EXECUTE` granted
  to `surya_app` only.

The app never sees a lease row outside its scope: the function returns only scope ids.

**The sweep.** `internal/secrets/reaper.go`, started by `surya-agentgw` (which owns the broker):
every `secrets.reaper_interval` (default 30 s, schema bounds 5–300 s), call the function, then
for each row build a principal scoped to that tenant and environment (`Issuer: surya:system`,
`Subject: lease-reaper`, no roles) and call `RevokeExpired`, which runs inside
`tenancy.WithTx` as today. Principals are otherwise built only by authn; this is the one
exception, a constructor in `internal/secrets` that a test keeps private to the reaper. Audit before act is unchanged (`secret.lease.expired`). One failing pair is
logged and does not stop the others; the next sweep retries.

**Several replicas.** The mark step is an `UPDATE ... RETURNING`, so two sweeps never both
mark a lease. The retry query gains `FOR UPDATE SKIP LOCKED`, so two replicas never retry the
same lease at once. Backend `Revoke` is already idempotent. Since migration 0026 each retry doubles a
lease's wait, up to an hour, and a waiting lease does not make its scope due, so leases that can never
be revoked neither fill the batch of 100 nor the 200 scopes of a sweep.

**Tests.** RLS suite: `surya_app` still sees nothing outside its scope; the function returns
only due scopes and no lease columns; `surya_reaper` cannot read non-due rows or other columns
(`TestReaperSeesOnlyDueScopes`). Catalog test: the new role is `NOBYPASSRLS`. Integration:
`TestLeaseReaperRevokesAcrossTenants` (two tenants, two environments, expired and live leases,
audit records present, backend called once per lease with two reapers running). Chaos:
`TestReaperPostgresOutageNoRevokeWithoutAudit`.

## 4. Out-of-process suites

| Component | Suite test | What it proves |
|---|---|---|
| tlspolicy | `test/dast`: `TestTLSDowngradeRefused` | A TLS 1.2 client and a classical-only client are refused by running `surya-gw` and `surya-agentgw` listeners in `required`; a TLS 1.2 or classical-only model server is refused by the running gateway (fail closed, audited error). |
| tlspolicy (relay) | `test/chaos`: `TestModelRelayOutageFailsClosed` | Relay down or upstream down: calls fail closed, no plaintext fallback. |
| governor | `test/chaos`: `TestGovernorLoopHaltsRun` | A real agent run that repeats a tool call past `loop_repeats` is suspended and halted through NATS within the kill-switch budget, and the halt is audited. |
| sandbox | `test/sandbox` (new suite, tag `sandbox`): `TestSandboxPodIsolated`, `TestSandboxReaperDeletes` | On a kind cluster with gVisor and Cilium: the pod runs under the gVisor RuntimeClass, egress is denied, and the reaper deletes pods and policies when a task ends or is halted. A missing RuntimeClass is refused. |

The sandbox suite runs in its own CI job (kind, pinned by digest and SHA in `tools.lock`). It is
the slowest item and the most likely to slip; if kind plus gVisor is not stable on
GitHub-hosted runners, it stays scheduled for 12–23 Jan and is reported before then, not
dropped.

`test/components.json`: the three `gap` entries are replaced by these tests, the relay is
recorded under the `surya` binary (chaos and DAST), and `surya_reaper` under `secrets`.
Coverage floors for `tlspolicy`, `secrets` and `telemetry` only rise.

## Threats (STRIDE)

| Threat | Mitigation | Test |
|---|---|---|
| Disclosure: harvest-now-decrypt-later on the model link | relay in `required` mode, hybrid only | `TestRelayHandshakes` (unit), `TestTLSDowngradeRefused` |
| Spoofing: another container talks to the model server | mutual TLS with the Compose CA; plaintext only on loopback in Ollama's namespace | `TestRelayRequiresClientCert` |
| Elevation: relay used to reach other hosts | upstream fixed at start and must be loopback | `TestRelayRefusesNonLoopbackUpstream` |
| Disclosure: phone numbers in logs/audit | new digit rule; identifiers set aside first | `redact_test.go` cases, red-team corpus |
| Elevation: reaper role used to read other tenants' leases | only scope ids returned; column grants; due-rows policy; no BYPASSRLS | `TestReaperSeesOnlyDueScopes`, `TestCatalogInvariants` |
| Repudiation: revocation without a record | audit before act, unchanged | `TestReaperPostgresOutageNoRevokeWithoutAudit` |
| Denial of service: `required` against a classical IdP | runbook check first; stays `preferred` if the IdP cannot do hybrid | runbook step; `TestRunRequiredPostQuantumTLS` |

## Delivery

Two code PRs, both linked to #45 (Ram agreed 2026-12-17 to this exception to one PR per
issue, so that OSS-01 (#38) is not held up by work planned for mid-January):

| PR | Items | Target |
|---|---|---|
| 1 | Compose TLS (relay, model `tls` block, `required` in Compose) and phone redaction | before OSS-01 merges, week of 17 Dec |
| 2 | tlspolicy and governor suites, lease reaper, sandbox suite | 12–23 Jan |

Tracking: the checklist on #45 lists every item with its PR, and #45 stays open until PR 2
merges. Each PR removes its items from STATUS "Next" and its gaps from `test/components.json`.

## Done when

Each item is gone from STATUS "Next", `test/components.json` has no `governor`, `sandbox` or
`tlspolicy` gap, both Compose gateways run `post_quantum_tls: required`, and
`make verify-all` is green.
