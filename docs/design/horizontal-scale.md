# Design: horizontal scale (OSS-05)

Issue: [#42](https://github.com/NagaRameshKB/surya/issues/42). Requirement:
[OSS-05](../requirements/oss-adoption.md#oss-05-horizontal-scale). Plan:
[v0.2-plan.md](../requirements/v0.2-plan.md) (track D). Status: proposed; the PR review is the
approval gate (Rule 22). No code until it is approved.

## 1. Problem

The component review of 2026-12-13 (STATUS "Scalability gaps") found that SURYA runs on more
than one replica but is not correct there in four places, and is not proven there at all:

1. **No HorizontalPodAutoscaler.** `deploy/helm/surya` fixes `gateway.replicas: 2` and
   `agentgw.replicas: 3`. Both probes hit `/healthz`, which answers `ok` before the halt plane
   has synced, so a pod added under load serves fail-closed denials until it catches up.
2. **Console stream limit is per replica.** `console.Service.acquire` counts streams in a
   process-local map (`internal/console/stream.go`). With three agentgw replicas a user gets
   up to 12 streams, each polling PostgreSQL every 500 ms.
3. **Early token-exchange revocation is per replica.** `secrets.TokenExchange` keeps
   `lease id -> token` in memory (`internal/secrets/tokenexchange.go`). When another replica
   (the reaper, a kill-switch `RevokeTask`, a retry sweep) or the same replica after a restart
   revokes the lease, `Revoke` finds no token, **returns nil, and the broker records
   `backend_revoked_at`**: the revocation is confirmed although the token was never revoked.
   This is a silent correctness bug, not only a scale gap.
4. **Halt-audit spool is in memory.** `killswitch.spool` (`internal/killswitch/spool.go`)
   retries kill-switch audit events the ledger refused when the halt was issued (decision D1 of
   M4: a halt never waits for the audit). A pod restart before PostgreSQL recovers loses the
   record; the halt itself stands in NATS.
5. **No soak test** beyond the kill-switch benchmark.

## 2. Goals and non-goals

Goals: each gap closed with a test that fails before the fix; a soak harness that runs three
replicas of each gateway and checks for leaked leases, lost audit records and memory growth;
code merged in time for the **2-hour dry run by 16 Jan**, so the 24-hour soak can run (and run
again) before v0.2.0 on 31 Jan.

Non-goals: cross-region replication of the halt plane or ledger and DR automation (commercial,
per OSS-05's boundary); autoscaling on custom metrics (needs a metrics adapter; P1); the
published latency numbers (OSS-06, #43, reuses the soak harness).

## 3. Safety properties (the contract)

- **Fail closed stays fail closed.** Every new shared store is a security component: if NATS or
  PostgreSQL is unreachable, the new paths refuse (no stream, no confirmed revocation), never
  fall back to a per-replica answer that is less strict.
- **No new trust in shared stores.** Anything written to NATS that another replica acts on is
  authenticated (AEAD under the KEK) and covered by NATS publish permissions for agentgw only.
- **Invariants 1, 2, 6, 7 unchanged.** Environment id is in every new NATS key and subject;
  new tables or columns keep RLS; audit stays append-only and hash-chained.
- **A scaled-up pod is never ready before its halt plane has synced.**

## 4. Helm autoscaling (gap 1)

**Values** (per gateway, defaults shown):

```yaml
gateway:
  replicas: 2              # used only when autoscaling.enabled is false
  autoscaling: {enabled: true, minReplicas: 2, maxReplicas: 10, targetCPUUtilizationPercentage: 70,
                scaleDownStabilizationSeconds: 300}
agentgw:
  replicas: 3
  autoscaling: {enabled: true, minReplicas: 3, maxReplicas: 10, targetCPUUtilizationPercentage: 70,
                scaleDownStabilizationSeconds: 300}
```

- New template `templates/hpa.yaml`: `autoscaling/v2` HPA per gateway on CPU only. Memory is
  not a load signal for Go processes. Scale-up has no stabilization; scale-down waits 300 s and
  removes at most one pod per minute, so console streams and in-flight activities drain.
- With autoscaling on, the Deployment omits `spec.replicas`, so `helm upgrade` never fights the
  HPA. The template `fail`s if `minReplicas < 2` or `maxReplicas < minReplicas` (one replica
  is not a production install; the quick start uses Compose).
- The PodDisruptionBudget moves from `minAvailable: 1` to `maxUnavailable: 1`, which stays
  correct at any replica count.
- If metrics-server is missing, the HPA reports unknown metrics and holds `minReplicas`: the
  install behaves as today. The install runbook says so.
- `killswitch.replicas` (NATS KV stream replicas) is unrelated to pod count; the values comment
  says so to prevent confusion.

**Readiness gate.** New `GET /readyz` on both gateways, used by the readiness probe; liveness
stays on `/healthz`. `/readyz` answers 200 once, at startup, the halt plane has its first
signed state and a heartbeat and the governor subscription is live; after that it stays ready.
It deliberately does **not** go unready during a global halt or a later NATS outage: every pod
would drop out of the Service and the console, which an operator needs to see and lift the
halt, would become unreachable. Those states are already enforced by the plane (fail closed).

**Draining.** `terminationGracePeriodSeconds: 45` and a `preStop` sleep of 5 s so the endpoint
is removed before shutdown. On SIGTERM the console cancels live streams (the UI already
reconnects with `Last-Event-ID`), the Temporal worker stops taking tasks (in-flight activities
are retried by Temporal), and `httpx.Serve` keeps its 30 s shutdown.

**Per-replica state reviewed and left as is:** the LLM circuit breakers (`llmgw/failover.go`;
a per-replica breaker only fails over sooner, the safe direction), the environment-profile
cache (`envmgr/profiles.go`, TTL-bounded, same as one replica), the governor (already shared
over the NATS telemetry bus), and the lease reaper (every replica sweeps; `UPDATE ... WHERE
revoked_at IS NULL` and `FOR UPDATE SKIP LOCKED` make concurrent sweeps safe; a random jitter
of up to 20 % is added to the interval so replicas do not sweep in lock-step).

## 5. Console stream limit across replicas (gap 2)

**Decision: stream slots in a NATS KV bucket, `surya_console_streams`.** NATS is already on
agentgw's hot path; PostgreSQL is what the limit protects, so the limit should not add
PostgreSQL writes.

- Bucket: memory storage, replicas = `killswitch.replicas`, `TTL: 60s` (max age per entry).
- Key: `<tenant>.<environment>.<user>.<slot>`, where `<user>` is the first 32 hex characters of
  HMAC-SHA256(key, issuer `\0` subject). The key is derived from the KEK (`kek_env`) with HKDF
  (label `surya console stream slot v1`), so user identifiers (often email addresses) never
  appear in NATS. (Implementation note: the design first named `SURYA_CACHE_KEY`, which the
  agentgw config does not reference; the KEK is already required there.) `<slot>` is `0 .. max_streams_per_user-1`.
- **Acquire:** try `kv.Create` on slot 0, 1, … in turn; `Create` is atomic, so two replicas
  cannot take the same slot. All taken: `ErrBusy` (429, as today). NATS error: refuse with 503.
- **Hold:** every 20 s the holder renews with `kv.Update(key, holder, lastRevision)`. A failed
  renewal (NATS gone, revision moved) ends the stream with the existing `error` event.
- **Release:** `kv.Delete` with the last revision. A crashed pod's slots expire within 60 s.
- **Scope change, on purpose:** the limit becomes per (tenant, environment, user) instead of
  per (tenant, user), because invariant 2 puts the environment in every NATS key. A principal
  is already scoped to one environment, so for a user in one environment nothing changes.
- The in-process map is removed; tests use a real in-process NATS (`internal/testnats`).
- NATS permissions: `CN=surya-agentgw` gets `$KV.surya_console_streams.>` in
  `deploy/compose/config/nats.conf`; the Helm runbook lists the same subject for operators who
  run their own NATS.

## 6. Token-exchange revocation across replicas (gap 3)

The revocation endpoint (RFC 7009) needs the token itself, so whichever replica revokes needs
it. The requirement text says "NATS KV". **This design proposes the lease row in PostgreSQL
instead** (decision 1, taken 2026-12-18):

| | Lease row (proposed) | NATS KV |
|---|---|---|
| Atomic with the lease | yes: one `INSERT` writes lease and handle | no: a crash between issue and KV put leaves a lease with no handle |
| Tenant isolation | RLS, same as the lease | key prefix only; every agentgw replica can read every tenant's keys |
| Revocation path | already in PostgreSQL (`mark`, confirm) | adds NATS to it |
| New permissions or buckets | none | a bucket and agentgw permissions |

Design:

- `secrets.Credential` gains `Handle []byte`: backend-private revocation material, never
  returned to the caller. `secrets.Grant` gains `Handle []byte`, filled when revoking.
- `TokenExchange.Issue` sets `Handle` to the access token **only when `RevokeURL` is set**;
  without a revocation endpoint expiry is the revocation and nothing is stored. The in-memory
  `issued` map is deleted.
- Migration 0015 adds `revocation_handle bytea` to `surya.secret_leases`. The broker seals the
  handle with AES-256-GCM under a key derived from the KEK (HKDF, label `surya secret
  revocation handle v1`; agentgw config `kek_env`), with AAD = tenant `|` environment `|` lease
  id `|` backend, so a handle copied to another row does not open. Plaintext never reaches the
  database. (Implementation note: the design first named the cache's per-tenant data keys;
  those live in `llmgw/cache`, which `secrets` must not import, and the AAD already binds each
  handle to its tenant and environment.)
- The handle is set to NULL in the same statement that records `backend_revoked_at`, and by
  the reaper once the lease is past `expires_at`. A handle lives at most the lease (60–300 s)
  plus the retry window.
- **The bug fix:** `TokenExchange.Revoke` with `RevokeURL` set and no handle returns an error
  while the lease has not expired (the broker keeps it unconfirmed and retries), and confirms
  only once `ExpiresAt` has passed, because the token is dead by then. It never confirms a
  live token it did not revoke.

## 7. Durable halt-audit spool (gap 4)

**Decision (as the plan proposed): a JetStream stream, `SURYA_HALT_AUDIT`, not a local
volume.** A volume is lost with its pod under a Deployment and would need a StatefulSet; the
stream survives any pod and lets a surviving replica write a dead replica's records.

- **Event id first.** Every kill-switch audit event gets `event_id` (UUID v4) and
  `issued_at_unix_ms` in its payload before the first `Record` attempt. The ledger's
  `occurred_at` is the append time, so the payload keeps the halt's own time.
- **Write path** (in `auditFirst`, unchanged order: audit attempt, then the halt): if `Record`
  fails, publish the sealed event to `surya.halt.audit.<tenant>.<environment>` (environment
  `_` for tenant-level and global events) with `Nats-Msg-Id = event_id` and a 500 ms timeout.
  If that publish also fails, keep today's in-memory queue as the last resort; it retries the
  publish and the ledger, and logs at error level. The halt proceeds in every case (D1).
- **Stream:** subjects `surya.halt.audit.>`, work-queue retention, file storage, replicas =
  `killswitch.replicas`, `MaxAge` 30 days, `MaxMsgs` 100 000, discard new (a refused publish
  falls back to memory and logs), duplicate window 2 min.
- **Message:** JSON {event_id, principal (issuer, subject, tenant, environment, kind), event},
  sealed with AES-256-GCM under a key derived from `SURYA_KEK` (HKDF label `surya halt audit
  spool v1`), AAD = subject + event_id. Halt reasons are free text and may hold personal data,
  so they are not stored in NATS in the clear; and a message nobody with the KEK wrote does not
  open, so NATS write access alone cannot forge ledger records.
- **Drain:** every agentgw replica runs a pull consumer on one durable consumer
  (`halt-audit-drain`, ack wait 30 s, unlimited redelivery with back-off 1 s to 60 s). For
  each message: open it (failure: terminate the message, log at error level, count it), rebuild
  the principal context, call `RecordOnce`, ack.
- **Exactly once in the ledger.** New `audit.Store.RecordOnce(ctx, ev, eventID)`: in one
  `tenancy.WithTx` it takes the tenant's chain lock (`pg_advisory_xact_lock` on
  `'surya.audit:' || tenant`, the lock `surya.audit_chain()` already takes), checks for a
  `killswitch.*` record with that `event_id`, and appends only if there is none. This also
  covers the case that exists today: the first `Record` committed but timed out. A new migration
  adds a partial expression index on `(tenant_id, (payload::jsonb->>'event_id')) WHERE
  event_type LIKE 'killswitch.%'`. No UPDATE or DELETE on the ledger.
- Implementation note: the drain looks for an earlier record by payload `event_id` and event
  type (`audit.Recorder.RecordOnce`), with a partial index on `payload::jsonb ? 'event_id'`, so
  it works for any event that carries an id, not only `killswitch.*`. `kek_env` became a
  required agentgw setting, since every agentgw runs a controller.
- NATS permissions: agentgw may publish to `surya.halt.audit.>` and use the consumer API for
  `SURYA_HALT_AUDIT`; surya-gw gets nothing.

## 8. Soak harness (gap 5)

Revised 2026-12-22, after Ram chose a throw-away EC2 spot instance over a self-hosted runner
and created the AWS stack (`deploy/aws/surya-soak.yaml`, `docs/runbooks/soak-runner.md`).

- `test/soak/` (build tag `soak`), Go only. k6 is AGPL and fails the licence gate; a small Go
  load driver avoids a new dependency.
- Target: the quick start (`compose.yaml` + `compose.quickstart.yaml`) with the overlay
  `deploy/compose/compose.soak.yaml`: three replicas of each gateway on one PostgreSQL 18,
  NATS, Temporal, Dex and `surya-demo`, each replica on its own loopback port. Not kind and the
  Helm chart, as first written: the chart ships only the gateways, so kind would need
  PostgreSQL, NATS, Temporal and Dex manifests that exist nowhere else, while the quick start
  runs the same images and is already proven by the `quickstart` CI job. The soak tests what
  replicas share (database, NATS, Temporal); the chart's own scale behaviour (HPA, PDB,
  readiness, drain) stays covered by `helm_scale_test.go` and the unit tests of section 9.
- Two tenants (`surya dev seed --tenants 2`; the second's users are `operator-2`, ...) and a
  task-scoped credential on every demo-ops call: both environments name the secret backend
  `demo-sts`, a token-exchange stand-in in `surya-demo mcp -sts-clients`, which serves `/mcp`
  only for a live token it issued. Added 2026-12-23 after the first 2-hour run passed its
  lease check with 0 leases, only ever restarted surya-agentgw, and used one tenant.
- Load, mixed, spread over the replicas in turn and over both tenants: agent runs over A2A (HITL-gated writes that
  the driver approves on another replica, and quarantined reads), governed chat completions on
  `surya-gw`, a run halt every 5 min (a run waiting for approval; approving it afterwards must
  not run it; tenants take turns), a cross-tenant probe as often (a write waiting for
  approval in one tenant: the other tenant's users must not read it, decide or see its
  approval, and their halt, scoped to their own tenant, must not stop it: it completes once
  its owner approves), and every 2 min the console's per-user
  stream limit held open across replicas with one stream more, which must be refused.
- Faults: a gateway replica killed and restarted (no drain) every 30 min, going round
  surya-gw and surya-agentgw replicas 2 and 3 in turn, and a 2-minute
  PostgreSQL outage every 3 hours (once, halfway, in a 2-hour run). Replica 1 of each gateway
  is never killed: it is the memory reference.
- Not in the soak: the global halt and its lift. They need an MFA claim and two different
  administrators, which the quick start's Dex users cannot give; `test/chaos` covers them.
- Checks at the end, after 6 minutes for leases, the spool and slot TTLs to settle (any one
  fails the run): every tenant leased credentials, and no lease is past `expires_at +
  RetryGrace` without `revoked_at` and `backend_revoked_at`; no cross-tenant probe leaked;
  once two restarts ran, both gateways were among them; every halt the driver issued has exactly one ledger record; `surya
  audit verify` passes for every tenant; `SURYA_HALT_AUDIT` is empty; no stream slot is left;
  the per-user stream limit was never exceeded; all six replicas are ready; the reference
  replicas never restarted, and their median working set grows less than 10 % from the
  first hour after the baseline to the last hour of the run (a single sample's wobble made the
  first 24-hour run fail at 10.6 % on a flat series; changed 2026-12-28); at least 90 % of runs (overall and per tenant), chat
  calls, halts and stream probes succeed, and runs complete in every hour.
- Report: JSON (status, commit, host and instance type, counts, last errors, events, memory
  samples, checks), reused by OSS-06. The same report without checks, status `running`, is
  written every hour as `progress.json` and uploaded beside it; an interrupted run's report is
  built from the last one (added 2026-12-27, after a 24-hour spot run was reclaimed past 12 hours
  and left nothing but a stub). `test/soak/soak.sh <duration> [report]` runs it on any
  Linux machine with Docker and Go; `make test-soak HOURS=2`.
- Runner: one EC2 instance per run, 4 vCPU / 16 GB (m7i.xlarge, then m7a.xlarge, then
  m6i.xlarge), Ubuntu 24.04, spot by default. `.github/workflows/soak.yml`
  (`workflow_dispatch` only, inputs `hours` 2 or 24 and `on_demand`) runs in the GitHub `soak`
  environment, which needs Ram's approval and allows `main` only; GitHub OIDC assumes the
  `surya-soak-launch` role, which can only launch from the `surya-soak` launch template. The
  job launches and ends. The instance clones the commit, runs `test/soak/bootstrap.sh` (Docker,
  Go, `soak.sh`), uploads the report and logs to S3 with its own role (PutObject under
  `soak-reports/` only) and powers off, which terminates it; a 26-hour shutdown is the
  backstop. The security group allows no inbound traffic.
- Spot interruption: the instance polls for the two-minute notice and uploads an
  `interrupted` report, which counts as not run. `.github/workflows/soak-collect.yml` runs
  hourly in the `soak-watch` environment (no approval, `main` only, a read-only role that can
  also terminate soak instances older than 27 hours): it attaches each new report to its run as
  an artifact, fails on a failed soak, and after an interruption on the first attempt starts
  attempt 2 on another instance type and zone, which waits for approval again. The 24-hour run
  can be started on demand instead. Collection is hourly because a GitHub-hosted job stops
  after 6 hours.
- Needed by **12 Jan** for the 2-hour dry run (by 16 Jan).

## 9. Tests (each fails before its fix)

| Gap | Test | Where |
|---|---|---|
| 1 | rendered chart: HPA present, Deployment has no `replicas`, PDB `maxUnavailable: 1`, render fails with `minReplicas: 1` | `check-deploy` rendered-chart tests |
| 1 | `/readyz` is 503 until the plane has state + heartbeat, then stays 200 through a global halt | `internal/agentgw`, `internal/llmgw/httpapi` |
| 2 | `TestStreamLimitAcrossReplicas`: two console services on one NATS, 4 streams on A, the 5th on B is refused; a slot frees after its holder dies (TTL) | `internal/console` |
| 2 | NATS down: stream refused with 503 | `test/chaos` |
| 3 | `TestTokenRevokedByOtherReplica`: issue via one `TokenExchange`, revoke via a fresh one; the revocation endpoint gets the token (today it is never called and the lease is confirmed) | `internal/secrets` |
| 3 | live lease with no handle is not confirmed; handle sealed and bound to its row | `internal/secrets` |
| 4 | `TestHaltAuditSurvivesRestart`: ledger down, halt on controller A, A closed, ledger up, controller B drains: exactly one record | `internal/killswitch` |
| 4 | `TestHaltAuditRecordOnce`: a committed-but-timed-out append is not duplicated; a forged spool message is dropped | `internal/killswitch`, `internal/audit` |
| 4 | agentgw pod killed during a PostgreSQL outage, record appears after recovery | `test/chaos` |
| 5 | the soak itself; `make test-soak HOURS=2` | `test/soak` |

`test/components.json` gets the soak suite and the new chaos tests under agentgw; coverage
floors for `console`, `secrets`, `killswitch` and `audit` only rise.

## 10. Threats (STRIDE)

| Threat | Mitigation | Test |
|---|---|---|
| Spoofing: forged spool message writes a fake halt record | AEAD under the KEK; publish only by agentgw | `TestHaltAuditRecordOnce` (forged case) |
| Tampering: handle moved to another lease | AAD binds tenant, environment, lease, backend | handle binding test |
| Repudiation: halt with no ledger record after a restart | durable stream + drain by any replica | `TestHaltAuditSurvivesRestart`, chaos |
| Disclosure: tokens or halt reasons at rest | sealed in PostgreSQL and NATS; handle cleared on confirm; user ids HMAC'd in KV keys | unit tests |
| Denial of service: user opens streams on many replicas | shared slots; NATS down refuses | `TestStreamLimitAcrossReplicas`, chaos |
| Denial of service: autoscaler runs away | `maxReplicas`, scale-down stabilization | rendered-chart test |
| Elevation: pull request runs code on the self-hosted runner | soak workflow is `workflow_dispatch` only | `make test-tooling` check on `soak.yml` triggers |

## 11. Delivery

Five PRs, all linked to #42. PRs 2–4 do not depend on each other and can land in any order.

| PR | Contents | Size | Target |
|---|---|---|---|
| 1 | Helm HPA, PDB, `/readyz`, draining, reaper jitter | S | 29–31 Dec |
| 2 | Durable halt-audit spool, `event_id`, `RecordOnce`, index migration | M | 2–7 Jan |
| 3 | Revocation handle in the lease row (migration), the confirm-without-revoke fix | S | 5–8 Jan |
| 4 | Console stream slots in NATS KV | S | 7–9 Jan |
| 5 | Soak harness, `soak.yml`, `make test-soak` | M | 12–15 Jan |
| — | 2-hour dry run on Ram's runner | — | by 16 Jan |
| — | 24-hour soak, results in the v0.2.0 release notes | — | 26–29 Jan |

If PR 5 slips, the dry run can still start on 16 Jan with a reduced driver (completions and
halts only), because the four code gaps are already merged.

## 12. Open decisions

1. **Token handles in the lease row (PostgreSQL) instead of NATS KV,** as section 6 argues.
   **Decided (Ram, 2026-12-18): lease row.** OSS-05's requirement wording is updated to match.
2. **Autoscaling on by default** with today's replica counts as the minimum. Recommended: with
   no metrics-server it simply holds the minimum.
3. **Stream limit scope** becomes per (tenant, environment, user). Recommended (invariant 2).

## 13. Done when

STATUS "Scalability gaps" is empty; each test in section 9 passes and fails on `main`; the
2-hour dry run and the 24-hour soak pass on three replicas; `make verify-all` is green.
