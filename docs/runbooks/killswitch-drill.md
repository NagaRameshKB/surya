# Kill-switch drill and emergency halt

Run the drill quarterly and after every key rotation or upgrade. It uses the production API,
so it is also the emergency procedure.

Roles: a **platform operator** with MFA (`acr` MFA) can halt globally; lifting needs **two
different** platform operators. Any `operator` can halt a single run.

## Halt one run

Console: Mission Control → run → **Halt run**. API:
```sh
curl -sS -X POST https://agentgw/v1/halts/runs/<run-uuid> -H "Authorization: Bearer $T" \
     -d '{"reason":"drill"}'          # 202
```
The run's secret leases are revoked at once, its sandbox is reaped, and the workflow
stops at its next guard (every model and tool call checks the halt state first). Run ids are
UUIDs; anything else is a 400.

## Global halt

Console: Mission Control → **Halt platform** (MFA session). API:
```sh
curl -sS -X POST https://agentgw/v1/halts/global -H "Authorization: Bearer $T" -d '{"reason":"drill"}'
curl -sS https://agentgw/v1/halts/status -H "Authorization: Bearer $T"
```
Expected within 100 ms on every gateway replica: every model call, tool call and new task is
refused; running workflows stop at their next guard. `make bench-killswitch` measures the
propagation p99 across 20 processes.

## Lift (two-person rule)

```sh
# operator 1
curl -sS -X POST https://agentgw/v1/halts/global/lifts -H "Authorization: Bearer $T1" -d '{"reason":"drill over"}'
# -> {"id":"<lift-id>", ...}   valid for 10 minutes
# operator 2 (a different subject)
curl -sS -X POST https://agentgw/v1/halts/global/lifts/<lift-id>/confirm -H "Authorization: Bearer $T2"
```
The same subject confirming its own request is refused. An expired lift request must be asked
for again.

## What to record

- Time of halt, time every replica reported halted (gateway logs), time of lift.
- Audit records: `killswitch.halt`, `killswitch.lift.request`, `killswitch.lift.confirm`
  (`surya audit export --tenant <uuid>` as the auditor).
- Any call that succeeded between halt and lift is a failed drill: open an incident.

## Halt plane failure

If NATS is unreachable or the halt state cannot be verified (unknown key, bad signature,
missing RESUMED state), gateways refuse governed work. That is the intended fail-closed
behaviour; fix NATS or the key configuration, do not work around it.
