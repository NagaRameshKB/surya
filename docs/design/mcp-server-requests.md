# Design: request and connect MCP servers from the console

Status: approved by Ram on 2026-12-24 (PR #118), decisions D1 to D3 as recommended: part A in v0.2,
parts B to D in v0.3.
Requested by Ram on 2026-12-23. Builds on `agent-registration.md` (PR #105) and overlaps with OSS-13,
the MCP supply-chain shield ([#50](https://github.com/NagaRameshKB/surya/issues/50)).

In short: a team asks for a server in the console, a second person approves it, and it is connected
without a restart. Connecting a server gives no agent anything. Its tools still go through Git review
and a signed release, and an agent can use them only if they are in its approved record.

## 1. Today

Checked in the code on `main` at e3aa487:

| # | Step or finding | Where |
|---|---|---|
| F1 | The operator adds the server's name, credential kind and MCP revision to `mcp_servers` in `agentgw.yaml` and restarts the gateway. The entry is shared by every tenant. | `internal/agentgw/build.go` |
| F2 | If the server needs a login, the operator also adds its URL to the `audiences` of a secret backend. | `internal/secrets/tokenexchange.go` |
| F3 | A tenant admin adds the URL to the environment's `mcp_endpoints` through the API. One person can do this alone. | `internal/envmgr` |
| F4 | The team adds a manifest per tool in Git and releases it. | `internal/release` |
| F5 | **`mcp_endpoints` is checked only at release.** Removing a URL does not stop calls to tools that are already released. | `materialize` is the only caller of `Env.Allows` |
| F6 | The operator's entry has no URL; the URL comes from each tool manifest. So a new address can be used under a known server name with only steps F3 and F4. | `Gateway.Backends` is keyed by name |
| F7 | A server's tools are compared with the signed manifests only when someone lists them, not on calls, and a changed description is not noticed. | `internal/mcpgw/drift.go`, `tools.Drift` |
| F8 | The gateway connects to any address its network allows. That is safe while only operators and admins choose URLs, but not once more people can. | `mcpgw.NewUpstream` |

## 2. Goals and non-goals

Goals:
1. A team can request a server without access to the gateway's configuration.
2. Nobody connects a server alone.
3. An approved server works on every replica without a restart, and a blocked one stops at the next call.
4. A request cannot be used to reach internal services or to obtain another service's token.

Non-goals: STDIO servers and pinning a server by digest (OSS-13); servers that need a fixed API key or a
sign-in per user (section 5); A2A peers; approving tools in the console (section 6, decision D1);
hosting servers.

## 3. The path

1. **Request.** In the console, a developer opens "MCP servers" and fills in a name, the URL, what it is
   for, the owning team and contact, what data will be sent to it, and whether it needs a login. The
   request is for the environment they are signed in to.
2. **Check.** SURYA checks the address (section 5) and, for a server without a login, reads its tool
   list. The console shows the result, marked as the server's own unverified statement.
3. **Approve.** Someone other than the requester approves or rejects it with a reason. They see the
   request, the check result and whether the address is public or internal.
4. **Connected.** The next call can use it, on every replica.
5. **Tools.** The team picks tools, and SURYA drafts the manifests for a pull request (section 6). The
   normal release follows. Without one, the server is connected but offers no tool.

Each environment needs its own request, because its approver, credential and risk differ. "Request for
another environment" copies an approved one. Promotion to `prod` is refused while the server is not
connected there, and the promotion screen says so before anyone approves.

| Who | May |
|---|---|
| `developer`, `tenant_admin` (new action `mcp_server.request`) | Request, and withdraw their own request |
| `security_reviewer` in every environment; `tenant_admin` outside `prod` (new action `mcp_server.approve`) | Approve or reject, never their own request; MFA in `prod` and in the `strict` profile (decision D2) |
| `tenant_admin`, `security_reviewer`, `operator` (new action `mcp_server.block`) | Block a server at once, alone |
| Everyone with `agent.read` | See the list |

`security_reviewer` arrives with phase 4 of agent registration.

## 4. The record

New table `surya.mcp_servers`, one row per tenant, environment and name, with `ENABLE` and `FORCE` RLS:

| Field | Rule |
|---|---|
| `name` | Same pattern as in tool names; unique in the environment; `a2a` and names in `agentgw.yaml` are refused |
| `url` | Exact `https` URL, no credentials, query, fragment or wildcard |
| `protocol` | 2026-07-28 or 2025-11-25, chosen in the form, never taken from the server |
| `credential` | `none` or `environment` |
| `network` | `public` or `private`, set by the check and shown to the approver |
| `purpose`, `team`, `contact`, `data` | Shown to the approver |
| `status` | `pending`, `active`, `rejected`, `blocked` |
| `requested_by`, `decided_by`, reason, times | For the audit trail |

- The release key signs the row, like `agent_logins`, and every use verifies it. An edited row is refused.
- Every step is written to the audit ledger before it takes effect: requested, checked, approved,
  rejected, blocked.
- A pending request expires after 14 days. An environment has at most 64 connected servers and 20
  pending requests.
- Any change is a new request. The current record stays in use until the new one is approved.
- Unblocking also needs a new approval.

**In the gateway.** `Backends` and `Protocols` become one lookup by tenant, environment and name: first
the servers in `agentgw.yaml`, which keep working, then this table. For a server from the table, the
tool's URL must equal the record's URL, on every call (closes F6 for these servers). The row is read on
each call and not cached, so a block applies to the next call. A call in progress ends within
`call_timeout_seconds`; the kill switch stays the way to stop it sooner. If PostgreSQL is unreachable the
call is refused, as today.

**At release.** `materialize` accepts a tool if its URL is in `mcp_endpoints`, as today, or if it matches
an active record of the same name. An approved server needs no `mcp_endpoints` entry.

## 5. What a request must not make possible

**Reaching internal services.** The form gives more people a way to make the gateway open connections. The
operator therefore sets the limits in `agentgw.yaml`, and the feature is off until they do:

```yaml
mcp_requests:
  enabled: true
  public: true                       # public addresses may be requested
  private_networks: [10.20.0.0/16]   # internal ranges that may be requested; default none
```

- The address is checked when the connection is opened, on the IP address actually used, for the first
  check and for every call. A name that later points elsewhere is refused.
- Loopback, link-local and cloud metadata addresses are always refused, whatever the operator lists.
  Private and reserved ranges are refused unless listed.
- The gateway never follows redirects (already so), accepts TLS 1.3 only (already so), and caps the size
  and duration of the answer.
- The check sends no credential, runs at most 10 times an hour per person, and reports only "reachable",
  "not reachable" or "not allowed", so it is a poor network scanner.
- With an outbound proxy, the gateway sees only the proxy's address. The operator must then set
  `egress_proxy: true`, which states that the proxy applies these rules. Otherwise requests are refused.

These follow the [MCP security guidance](https://modelcontextprotocol.io/specification/2026-07-28/basic/security_best_practices)
on server-side request forgery: private ranges, redirects, DNS changes and egress proxies.

The network must also allow the connection. The Helm chart blocks all outbound traffic that is not
listed (`networkPolicy.egressCIDRs`), so an operator who enables requests decides once which ranges the
gateway may reach. SURYA does not change network rules.

**Obtaining a token for something else.** If a requester could type the token's audience, they could have
a token for another service sent to their own server. So nobody types it: the audience is always the
server's URL. The identity provider must know that audience, or it issues no token. A secret backend serves requested
servers only if the operator sets `requested_servers: true` on it, and the existing `allow` list per
tenant and environment still applies. A server that needs a different audience stays an operator entry.

**Not supported: fixed API keys and sign-in per user.** SURYA leases tokens for 60 to 300 seconds and never
stores long-lived credentials. Many hosted servers accept only such a key or a user's sign-in, so they
**cannot be connected this way**. The form says so before anyone fills it in. An organisation can put a
small proxy it runs itself in front of such a server.

**Misleading the reviewer.** Everything the server says about itself is shown as plain text, with length
limits and control characters removed, and never as a recommendation. SURYA cannot judge whether a
server is honest. Approval means "this address may be contacted from this environment".

## 6. Tools stay in Git

After approval, the server's page lists its tools. The team selects some and gets draft manifests:

- **The strictest setting is the default:** `access_mode: write`, `requires_hitl: true`. What the server
  claims ("read-only") is shown beside the tool but not applied (invariant 5). The team lowers it in the pull
  request, where the reviewer sees the change.
- The draft includes the schema and description exactly as the server sent them. The description reaches
  the model, so the pull request asks the reviewer to read it for hidden instructions.
- Tool names must fit the manifest's pattern, which has no capital letters. Tools with other names are
  listed as not usable, with the reason.
- The console opens GitHub's "new file" page with the draft filled in, as phase 6 of agent registration
  does for records, and offers a download when the draft is too long for a link. SURYA stores no GitHub
  credential.

Why not approve tools in the console as well: a tool's risk decides when a person is asked, so it needs
the same signed, promoted and reversible path as today. A second path would be a way around it.

**Fit with agent registration:**

| Topic | Result |
|---|---|
| Agent record | Unchanged. A connected server adds no tool to any agent |
| New tool for an agent | New security review, by the existing rule. The review screen shows the server's record next to "hosts the tools may reach" |
| Tools shared between packs (`requires`) | Unchanged. The reviewed digest covers the server's URL |
| Off switch per agent | Independent. Blocking a server affects every agent that uses it, and the console lists them first |
| Server record in the bundle? | No. A bundle moves unchanged between environments, but the approval and the credential differ per environment. Logins are kept out of the bundle for the same reason |

A server belongs to the environment, not to the team that asked for it: any pack released there may
declare tools on it. Teams that must not share servers need separate environments.

## 7. Threats and tests

| Threat | Control | Proof (each fails without its change) |
|---|---|---|
| Requester approves their own server | Policy compares requester and approver | Rego tests; DAST |
| Admin of a `prod` environment connects a server without security | Only `security_reviewer` approves in `prod` | Rego tests |
| URL points to an internal service, or does so later | Check on the address at connection time | Unit tests with changing DNS answers; DAST with loopback, metadata and private addresses |
| Token for another service | Audience is always the server's URL | Unit test; integration with the demo token service |
| Tool manifest with another URL under a connected name | URL must equal the record on every call | `mcpgw` test; red-team probe |
| Edited row | Signature on every use | Tamper test |
| Another tenant's servers | `ENABLE` + `FORCE` RLS | `make test-rls` |
| Blocked server still used by one replica | No cache | Integration with two gateways |
| Hostile tool list: huge, slow, or with instructions | Size and time limits; plain text only | Unit test; browser test |
| PostgreSQL down | Call refused | Chaos test |

The extra read per call is measured in `test/bench`; its cost is not known yet.

## 8. Delivery

| Part | Content | Size | True afterwards |
|---|---|---|---|
| A. Close today's gaps | `mcp_endpoints` checked on every call (F5); optional `url` on `mcp_servers` entries (F6) | S | Removing a URL stops its calls |
| B. Records and gateway | Table, API, policy actions, address check, lookup without restart | L | Servers can be requested and approved through the API |
| C. Console | List, form, approval, block | M | Teams do it themselves |
| D. Tool drafts | Tool list and draft manifests | M | The step into Git is filled in for them |

Sizes as in `v0.2-plan.md`: S up to 2 days, M 3 to 5 days, L 1 to 2 weeks. Part A does not depend on the rest. It changes
behaviour for anyone who removed a URL and still relies on its tools, so the release notes must say so.
Parts B to D need phase 4 of agent registration (`security_reviewer`), and D reuses phase 6. F7 stays
with OSS-13, which already requires approval for a changed description or schema.

**What part A settled.** A removed URL stops working within 10 seconds, because the list is read with the
environment's other settings, which each replica caches that long; servers from the table (part B) are
not cached. The check covers A2A peers too, and a removed server's tools are no longer listed. An
environment with an empty list reaches no tool server.

## 9. Decisions for approval

- **D1. Tools.** Recommended: Git review and a release, with drafts from the console. Alternative: also
  approve tools in the console. Faster, but a second way to set a tool's risk, without the evaluation and
  promotion steps.
- **D2. Who approves.** Recommended: a security reviewer in `prod`; elsewhere a security reviewer or
  another tenant admin. Alternative: a security reviewer everywhere (stricter, slower for `dev`).
- **D3. When.** Recommended: part A in v0.2, because an admin who removes a URL today would expect access
  to end; parts B to D in v0.3, together with OSS-13, so agent registration is not delayed. Alternative:
  everything in v0.3.
