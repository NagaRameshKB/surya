# Kill-switch drill and emergency halt

Run the drill quarterly and after every key rotation or upgrade. It uses the production API,
so it is also the emergency procedure.

Roles: a **platform operator** with MFA (`acr` MFA) can halt globally; lifting needs **two
different** platform operators. Any `operator` can halt a single run or stop one agent.

## Halt one run

Console: Mission Control → run → **Halt run**. API:
```sh
curl -sS -X POST https://agentgw/v1/halts/runs/<run-uuid> -H "Authorization: Bearer $T" \
     -d '{"reason":"drill"}'          # 202
```
The run's secret leases are revoked at once, its sandbox is reaped, and the workflow
stops at its next guard (every model and tool call checks the halt state first). Run ids are
UUIDs; anything else is a 400.

## Stop one agent

Console: Agents → **Stop**. API (`operator`, `tenant_admin` or `platform_operator`, no MFA):
```sh
curl -sS -X POST https://agentgw/v1/halts/agents/<name> -H "Authorization: Bearer $T1" -d '{"reason":"drill"}'         # 202
curl -sS https://agentgw/v1/halts/agents -H "Authorization: Bearer $T1"                                                # who is stopped, and by whom
curl -sS -X POST https://agentgw/v1/halts/agents/<name>/resume -H "Authorization: Bearer $T2" -d '{"reason":"fixed"}'  # 200
```
Both gateways cancel the agent's calls in progress and refuse new calls and runs, in the caller's
environment only. Its open runs are cancelled and their leases revoked. Stopping works while
PostgreSQL is down. **Resuming** needs an `operator` or `tenant_admin` other than the person who
stopped it, with MFA in `prod`, and a working PostgreSQL. The runs it had never continue: the agent
starts new ones. **Automatic stop:** after three runs of an external agent were stopped as hijacked within an
hour, the sentinel stops the agent (`stopped_by: sentinel`). Only a `security_reviewer` resumes it, with MFA in
`prod`. Another hijacked run in the same hour stops it again. If the console says that nobody signed the stop, the halt value was changed or
deleted in NATS: treat it as an incident, stop the agent again, then have a second person resume it.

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
- Audit records: `killswitch.halt`, `killswitch.agent.resume`, `killswitch.lift.request`, `killswitch.lift.confirm`
  (`surya audit export --tenant <uuid>` as the auditor).
- Any call that succeeded between halt and lift is a failed drill: open an incident.

## Halt plane failure

If NATS is unreachable or the halt state cannot be verified (unknown key, bad signature,
missing RESUMED state), gateways refuse governed work. That is the intended fail-closed
behaviour; fix NATS or the key configuration, do not work around it.
