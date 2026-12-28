# Design: proof of who launched a run, without handing over a login

Status: **approved** (D1: a launch-only audience) and built, 2026-12-28. Changes section 9 of
[agent-registration.md](agent-registration.md).

## Problem

`POST /v1/runs` with `launch: person` carries the launcher's access token in
`X-Surya-Launched-By`. `surya-agentgw` checks it with the verifier of its own logins, so it has
to be a token the whole API accepts, and the agent holds it until it expires. If the launcher may
decide approvals and is not listed in the agent's `owner.operators`, a compromised agent can:

1. register a second run as `launch: service`, which has no launcher;
2. make a gated call in it;
3. approve that call as the launcher.

The requester, launcher and operator rules all pass, so invariant 5 (a person decides) is gone.
With a tenant admin's token the agent can also bind logins, change budgets and resume agents.

## Proposal

The launcher's proof becomes a token that is good for nothing else: same issuer, **its own
audience**.

- `oidc.launch_audience` in the agentgw config, for example `surya-launch`. It must differ from
  `oidc.audience`; the gateway does not start otherwise.
- `X-Surya-Launched-By` is checked by a second verifier for that audience: same issuer, keys,
  algorithms, allowed clients and claims. Everything section 9 already checks stays: a person, not an
  agent, of the same tenant and environment.
- A launch token that also names `oidc.audience`, or the audience of `surya-gw` where the config names
  that gateway, is refused. So an agent that still sends a full login token gets an error,
  and the mistake shows at once.
- Logins need no change: they already refuse a token without their own audience. A test pins it.
- Without `launch_audience`, `launch: person` is refused with a message that names the setting.
  Nothing falls back to the old behaviour.

The application asks the identity provider for the launch audience when the person signs in to it,
or exchanges its own token for one (RFC 8693). The quick start's Dex does it with one more client
and the scope `audience:server:client_id:surya-launch`.

## Alternative: a single-use ticket from SURYA

The person calls `POST /v1/launches` and hands the ticket to the agent, bound to one agent and one use.
It is tighter, but someone has to call SURYA with the person's full token. In a chat bot or a web
app that is the agent's own backend, so the agent would hold the full token again. It only helps
where the person starts every run from SURYA's console. It also takes a table, a route and a page.

## What remains

- A launch token can be sent again until it expires, by the application that holds it. That names the person
  as launcher of more runs, which only takes approval rights away from them.
- An agent can still claim `launch: service` to hide a launcher. As before, only the operators
  list covers that.
- Every identity provider needs one more audience. That is a setup step for each installation.

## Work

Config schema and check, second verifier, the refusals above, error text, quick start (Dex client,
`dev token --launch`), `surya-sdk` (documentation of `launched_by`; no API change), runbook
`register-agent.md`. Tests: unit, DAST (a login token as launch proof, a launch token on every
API route, a token with both audiences), and the two-run attack above. One pull request.

There is no compatibility step: `launch` is in no release yet, and `surya-sdk` is not
published. It should land before both.

## Decision

D1: a launch-only audience, chosen on 2026-12-28 over single-use tickets.
