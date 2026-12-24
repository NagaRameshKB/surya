# Incident response

## First five minutes

1. **Contain.** Halt what is affected, not more:
   - a run: `POST /v1/halts/runs/<uuid>` (operator) or Mission Control → Halt run;
   - an agent or tenant misbehaving widely, or unknown blast radius: global halt
     (`POST /v1/halts/global`, platform operator with MFA). Governed work stops within 100 ms;
     leases are revoked and sandboxes reaped.
2. **Preserve.** Do not restart databases or delete pods yet. Export the ledger for every
   affected tenant as the auditor and verify it:
   ```sh
   surya audit export --tenant <uuid> > ledger-<uuid>.jsonl
   surya audit verify --tenant <uuid> --file ledger-<uuid>.jsonl --expect-head <last anchor>
   ```
3. **Open the ticket** with the halt time and the audit head.

## Triage by kind

| Signal | Where to look | Next |
|---|---|---|
| prompt injection suspected (sentinel flag, quarantine, governor suspend) | console run view: trace timeline, guard checks, sentinel score; `trace_events` for the run | confirm no gated tool ran (registry/HITL check in the trace); add the payload to `release/eval` red-team corpus |
| unexpected tool call | audit `tool.call` records (args digest, decision), HITL approvals table | revoke the approver's session at the IdP if the approval itself was abused |
| cross-tenant data exposure | audit records with a foreign `tenant_id`, RLS tests (`make test-rls`) | treat as critical: keep the global halt, page the owners of both tenants |
| leaked key or seed | which key: [key-rotation.md](key-rotation.md) | rotate now; for the halt key keep the platform halted until rotated |
| audit verify exit 3 | first failing seq in the verify output | the database was altered outside the gateways; restore from backup and compare |
| a tool server is compromised or misbehaves | audit `tool.call` records with its `server_url` | remove its URL from `mcp_endpoints` in every environment (`PUT /v1/environments/{name}` with the whole document): new calls are refused within 10 seconds; halt the runs that used it, because a call under way finishes |
| cost spike | Mission Control metrics, `llm_budgets`, per-run cap rejections | lower the environment budget via `PUT /v1/environments/{name}` |

## Recovery

1. Fix the cause (revoke, rotate, roll back the release: `POST /v1/releases/rollback`).
2. Add a regression: a red-team probe, a DAST case, a Rego test. CI runs them all
   (`make verify-all`).
3. Lift with two operators ([killswitch-drill.md](killswitch-drill.md)).
4. Post-incident review within five working days: timeline from the audit ledger, what failed
   open (anything that did is a defect against invariant 6), and the regression added.

## Notification

Follow the site's legal duties (GDPR Art. 33: 72 hours to the supervisory authority for a
personal-data breach; DPDP Act s.8(6) to the Data Protection Board). The audit export is the
evidence base; traces and previews are already redacted.
