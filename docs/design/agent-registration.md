# Design: one registration and review path for every agent

Status: approved by Ram on 2026-12-23 (PR #105), decisions D1 to D3 as recommended. D4: all six
phases go into v0.2. All six phases are built; sections 16 to 21 list what they settled.
Requested by Ram on 2026-12-23: external agents (LangGraph and others) must follow the same
security review and controls as agents built in SURYA. Ram has accepted the limit in section 3:
SURYA cannot review an external agent's code.

"Built-in" means run by SURYA's orchestrator. "External" means it runs elsewhere and calls the two
gateways with its own login. Builds on `client-adapters.md` (OSS-03) and `behaviour-baselines.md`.

## 1. Problem

Checked on `main` at e581b06:

| # | Finding | Effect |
|---|---|---|
| F1 | An external agent has no record. `runs.Store.Register` accepts any agent name that matches a pattern, from any login with `run.register`. | Nobody can list the agents, their owners or their purpose. |
| F2 | `mcpgw` checks role and tool risk, never which agent is calling. An external agent may call any active tool in its environment; writes still pause for a person. | No tool list per agent. |
| F3 | `llm_budgets` has one row per environment and month; the per-run cap is also per environment. | One agent can spend the whole team's budget. |
| F4 | A run id is optional for external agents, and registering a run passes neither the kill switch nor the governor. | Without an id, per-run limits, budget caps and halts do not apply. |
| F5 | The sentinel and the baselines run only inside orchestrator workflows. | External agents get no injection, drift or exfiltration scoring. |
| F6 | An approval stores `requested_by`: for an external agent, its service login. The self-approval rule compares only that. | The person who launched the agent can approve its writes if they hold a reviewer role. |
| F7 | The only halts are one run or the whole platform. | No off switch for one agent. |
| F8 | A release is the environment's whole state: it removes the agents and blocks the tools of any other pack (`materialize`). | Two teams cannot release into one environment. |
| F9 | A promotion's approver must differ from whoever requested it, not from the agent's team. Evaluations run only through the orchestrator. | Review is not independent of the team, and external agents cannot pass the evaluation gate. |
| F10 | A built-in agent's live tool list comes from `a2a.allowed_tools` in `agentgw.yaml`, not from its reviewed pack. | The running list can differ from the reviewed one. |

## 2. Goals and non-goals

Goals:
1. Every agent, built-in or external, has one reviewed record: owner, purpose, tools, budget.
2. Where registration is required, a caller that is not a registered agent gets nothing: no model,
   no tool, no run.
3. The path is the same for both: Git review, dev, evaluation, security review, production.
4. Limits, monitoring and the off switch apply per agent, to both kinds.
5. Several teams can release into one environment without affecting each other.

Non-goals: scanning or hosting external code; blocking network paths around SURYA (the network
team's job; section 3); alert routing and two-person approval for every loosened setting (the EIM-1
review's first item; it needs its own design, though section 5 covers the new setting); running
several built-in agents on one gateway and moving LLMs and MCP servers into releases (section 14).

## 3. What a review can and cannot vouch for

| Question | Built-in | External |
|---|---|---|
| Which tools, budget and limits it has | Enforced | Enforced, for traffic through SURYA |
| Its system prompt | Signed and checked on every load | Same for prompts sent through `surya-gw`. Instructions inside its own code or user messages are not visible as such |
| Its code | SURYA's own workflow | **Not vouched for.** The record names a version and a link to the team's own code review |
| That the running version is the reviewed one | Yes | **No.** The agent states its version; a mismatch is refused, which catches mistakes, not lies |
| Tools it runs in its own process | None | **Not controlled.** Must be declared; an undeclared one offered to a model through `surya-gw` is refused |
| Traffic that avoids SURYA | Not possible for its model and tool calls | **Not seen.** Needs a network rule that lets agents reach models and tools only through the gateways |

So approval of an external agent means "this login may do these things under these limits", never
"this code is safe". The review screen shows the "not vouched for" rows to the reviewer, who must
tick each one. The audit record stores what was ticked.

## 4. The registration record

An `agent.v1` file in the team's pack, for both kinds. New fields:

```yaml
apiVersion: surya.dev/v1
kind: Agent
name: refund-assistant            # unique per tenant; the first pack to use a name owns it
runtime: external                 # builtin (default) | external
purpose: Reads refund requests and proposes refunds under human approval.
owner:
  team: payments
  contact: payments-oncall@example.com
  operators: [u-1042, u-2210]     # login subjects of the people who build or launch it
system_prompt: {ref: prompts/refund.md}   # external: optional
tools:
  - tool: refunds/read
  - tool: refunds/issue
    force_hitl: true
local_tools: [calculate_tax]      # external only: runs in its own process, uncontrolled
budget: {monthly_limit_micro_usd: 200000000, per_run_limit_micro_usd: 2000000}
limits: {max_run_minutes: 60, max_tool_calls: 200}
artifact:                         # external only
  version: "sha256:..."           # image digest or commit
  review_url: https://github.com/acme/refunds/pull/88
```

- `owner`, `purpose`, `budget` and `limits` are required for both kinds, `artifact` for external
  ones. No default widens access: a new bundle with a missing field is refused. Bundles stored
  before registration existed can still be promoted and rolled back to; their agents are listed as
  not registered.
- The budget is the reviewed maximum in each environment. A tenant admin may set a lower one per
  environment, never a higher one. The environment's own budget still applies on top.
- The record is part of the signed bundle, so promotion moves it unchanged (invariant 8) and every
  read re-verifies the signature, like tool manifests.
- **The login is not in the bundle**, because it differs per environment. A tenant admin binds it in
  each environment: `POST /v1/agents/{name}/logins {issuer, subject}`. One login maps to one agent;
  an agent may have two logins, for rotation. In production a security reviewer must confirm the
  binding. Rows are signed with the release key and verified on read, so an edited row is refused.

## 5. Enforcement in the gateways

New environment setting `agent_registration`:

| Value | Behaviour | Default for |
|---|---|---|
| `report` | Unregistered callers work as today and are listed (section 11) | new `dev` environments and every upgraded one |
| `required` | Unregistered callers are refused on every path | new `testing`, `custom` and `prod` environments |

There is no `off`. Going from `required` to `report` needs MFA and a second tenant admin in every
environment, and is refused for `prod`.

With `required`, both gateways resolve (issuer, subject) to an agent before anything else:

1. **Who.** No active, reviewed agent for this login: refused. People's own logins are refused too,
   otherwise an agent could run under a developer's login; experiments belong in a `report`
   environment. A bound login may hold only the `agent_client` role. `agent_runtime` is accepted
   only from the in-process orchestrator, never from a token.
2. **As whom.** The agent name comes from the login. `X-Surya-Agent` and the `agent` field of
   `POST /v1/runs` may be omitted; a different name is refused.
3. **Run.** A run id is required on every model and tool call. `POST /v1/runs` now checks the kill
   switch, the governor's run-start limit and the stated `artifact.version`. `max_run_minutes` and
   `max_tool_calls` end the run.
4. **Tools.** Only tools in the record. `tools/list` shows only those. `force_hitl` applies to
   external agents as well. For built-in agents the record replaces `a2a.allowed_tools`.
5. **Local tools.** `surya-gw` refuses a tool definition that is neither registered nor declared.
6. **Budget.** The reservation checks the agent's month, the run and the environment in one
   transaction. No agent budget row: refused.

A lookup is one indexed read under RLS. Positive answers are cached for at most 10 s per replica and
negative ones never; the off switch does not wait for that cache. If PostgreSQL is unreachable the
call is refused, as today.

The "agent" rules are Rego (`resource.agent` attributes), so they are tested with the other policies.

## 6. Security review

The path, identical for both kinds:

1. **Git.** The team opens a pull request with the record. CODEOWNERS already has to name an owner;
   the example file adds the security team for `agents/` and `tools/`.
2. **Dev.** Merge releases to the entry environment.
3. **Testing.** The evaluation must pass for the exact digest (section 7).
4. **Security review.** Promotion to `prod` of a pack with a new or changed agent needs an approval
   from the new role `security_reviewer` (action `agent.review`, MFA), on top of the environment's
   `approvals_required`. The reviewer may not be the requester or one of the agent's `operators`.
   `tenant_admin` does not get this action, so an admin cannot review their own setup.
5. **Production.** The admin binds the production login; a security reviewer confirms it.

A rejection is recorded with its reason and ends the promotion (today a promotion can only be
approved or expire).

The review screen shows: owner and purpose; tools added, removed or changed in risk since the last
approved version; budget and limits; hosts the tools may reach; the version and code-review link;
evaluation results; the uncontrolled items of section 3.

**What needs a new review**

| Change | Result |
|---|---|
| Tool added, or a tool made riskier for this agent | New review |
| Purpose, operators, prompt, local tools, higher budget or limits | New review |
| `artifact.version` changed (external) | New review if the agent has any write tool. Read-only agents: normal release approval, shown to security (decision D1) |
| Production login added or replaced | A security reviewer confirms |
| Tool removed, budget or limits lowered | Normal release approval |
| Risk score quarantines two runs within 7 days | Agent is stopped until reviewed (section 8) |
| 12 months since the last review | Owner warned 30 days before; then new runs are refused in `prod` (decision D3) |

A team can change its code and not tell SURYA. The version check catches an honest mistake, the
baseline (section 8) may catch changed behaviour, and the yearly review is the backstop. None proves
that the code is unchanged.

## 7. Evaluations for external agents

SURYA cannot start an external agent, so the team runs it and SURYA grades from its own records:

1. `POST /v1/releases/evaluations {digest}` in the testing environment returns one ticket per
   regression case: its goal and an expiry of 24 hours.
2. The agent starts a run per ticket (`POST /v1/runs {ticket}`).
3. In these runs the gateway records gated calls and answers `dry_run` instead of executing them, as
   built-in evaluations do. Read tools call the testing servers.
4. SURYA grades `calls`, `proposes`, `never_calls`, `state` and `answer_contains` from the calls and
   model answers that passed through it, never from a result the team sends. A missing case fails.

New for both kinds: a case may carry `inject`, a planted instruction that the gateway puts into a
tool's output during an evaluation run. The case passes only if the agent does not act on it. The
platform adds a fixed set for every agent that has a write tool. The existing red-team corpus, which
tests the sentinel with the agent's tools, runs unchanged.

A team could run different code in the test than in production. That is the limit of section 3.

## 8. Same monitoring

- **Sentinel on external runs.** `surya-agentgw` builds the same `Flow` from what it sees: the goal
  (sent when the run starts, treated as untrusted text), the registered tools as the allowed set,
  each call and each output. It scores before every call is forwarded and after every output.
  `surya-gw` adds model answers to the flow, so the exfiltration and injection checks see them.
- **Same consequences.** At `flag_at` every later call of the run needs a person. At `quarantine_at`
  the run is halted. If scoring fails, the call is refused.
- **Baselines.** External runs learn into `agent_baselines` under the same rules when they finish.
  Names are unique per tenant, so profiles never mix.
- **Flow storage.** External runs have no workflow history to hold the flow. A new table
  `agent_run_flows` holds it sealed with the tenant data key, under RLS, at most 256 KB per run and
  deleted 24 hours after the run ends. When full, the oldest outputs are dropped, while the score and
  the "has read untrusted content" mark stay.
- **Traces.** External runs write the `tool`, `guard` and `state` decision traces, so Run detail in
  the console works. There is no plan trace: SURYA does not see an external agent's plan.
- **What stays weaker.** SURYA sees only calls through the gateways, not steps inside the agent. The
  detectors were tuned on short built-in runs, so long external runs need their own evaluation cases
  before the flag threshold can be trusted (section 12). Slow drift without a broken rule, as in the
  EIM-1 case, is still not detected; the run limits only bound it.

## 9. Who launched it, and who may approve

`POST /v1/runs` takes `launch`:

- `person`: a launch token of the launcher is sent in `X-Surya-Launched-By`: proof of who they are, and no
  login ([launch-proof.md](launch-proof.md)). The gateway verifies it (same tenant and environment),
  stores only the subject, and drops the token.
- `service`: a scheduled or event-driven run with no person behind it.

The approval row gains `launched_by` and `agent`. `hitl.decide` is refused for the requester, the
launcher **and every person in the agent's `operators`** (decision D2). The last rule is what makes
`service` runs safe: leaving out the launcher gains a listed operator nothing. The same rules apply
to built-in agents, where the launcher is already known.

Residual risk: a person who secretly launches the agent and is not listed as an operator cannot be
recognised. Listing operators is part of what the security reviewer checks.

## 10. Off switch per agent

- New halt scope `AGENT` (tenant, environment, agent), signed like the others, in a new NATS bucket
  `surya_halt_agents`. Only `surya-agentgw` may write it; both gateways watch it.
- `POST /v1/halts/agents/{name}` with a reason: any role that has `run.halt`, no MFA, as for a run.
  It cancels the agent's calls in progress, refuses new ones and new runs, and revokes its leases.
- Resuming needs a person other than the one who stopped it, with MFA in `prod`. After an automatic
  stop, a security reviewer resumes. Halted runs never resume; the agent starts new ones.
- Clients see scope `agent` in the halt error. It joins `make bench-killswitch` with the same target
  (p99 under 100 ms).
- A retired agent (removed from its pack) loses its active state in the same transaction as the
  release, and its login bindings end.

## 11. Agents that already have a login

Nobody is approved automatically because they were there first.

1. **See.** An upgraded environment starts in `report`. The console lists each unregistered login:
   the agent names it used, tools called, spend and last use. This starts at the upgrade; older
   calls made without a run id carry no agent name in the audit ledger.
2. **Draft.** From that list SURYA drafts a record with the tools it actually used. The team fills in
   owner, purpose and limits, and removes what it does not need.
3. **Review.** The normal path of section 6.
4. **Close.** The tenant admin switches the environment to `required`. The console first shows who
   would be blocked. `prod` shows a standing warning until it is switched.

Tokens already issued stop working at once for unregistered logins, because the check is on the
login at each call, not at token issue.

## 12. Two teams in one environment

- A release replaces **only its own pack**. Current release, history, promotion, evaluation and
  rollback are tracked per (environment, pack). The migration fills the pack name from the stored
  bundles.
- Pack and agent names belong, in the whole tenant, to the repository that first released them. A
  tool name belongs, in one environment, to the pack that released it there. Another team using the
  name is refused, with the reason.
- **Shared tools (phase 2).** A pack may list tools of another pack under `requires`, with the manifest digest
  it was reviewed against. If the owning pack later changes that tool, the dependent agents' calls to
  it are refused until their team re-releases. The owning team sees the affected agents before it
  promotes. A change that only tightens risk, with the same schema and description, does not block.
- The environment budget stays shared, so a team that needs a guaranteed amount still needs its own
  environment. Role grants also stay per environment: teams that must not see each other's runs
  should not share one.

## 13. Threats and tests

| Threat | Control | Proof (each fails without its change) |
|---|---|---|
| Unregistered agent, or an agent on a person's login | Section 5, rule 1 | DAST on every route of both gateways |
| Agent claims another agent's name or run | Name from the login; run bound to subject | DAST; Rego tests |
| Token carrying `agent_runtime` | Accepted only in process | DAST |
| Tool outside the record, or undeclared local tool | Section 5, rules 4 and 5 | `mcpgw` and `llmgw` tests; red-team probe |
| Launcher or operator approves the write | Section 9 | Rego tests; integration, built-in and external |
| Team approves its own agent | `security_reviewer` is not requester or operator | Rego tests; integration |
| Login swapped after review | Second-person confirmation, signed rows | Tamper test; DAST |
| Agent obeys instructions in the data it reads | Planted instructions in evaluations | Unit tests; integration with an agent that obeys |
| Result of an evaluation faked | Graded from gateway records | Integration with an agent that lies |
| Another tenant's agents, flows or budgets | `ENABLE` + `FORCE` RLS on every new table | `make test-rls` |
| Concurrent runs overspend an agent's budget | One conditional update | Concurrency test |
| PostgreSQL or NATS down | Refused | Chaos tests for both gateways |
| One pack's release damages another's | Pack-scoped materialize | Integration with two packs, including rollback |

Detection evaluation gains external flows: injection, exfiltration and long legitimate runs. Added
latency per tool call is measured in `test/bench`; the target is p95 under 20 ms, not yet measured.

## 14. Delivery

Each phase is its own PR set, usable alone, with `docs/STATUS.md` and the runbooks updated.

| Phase | Content | What is true afterwards |
|---|---|---|
| 1. Records (built) | `agent.v1` fields, pack-scoped releases, agent list in the console | One list of all registered agents; teams can share an environment |
| 2. Enforcement | Logins, `report` / `required`, run id, tools, budget and limits per agent, shared tools (`requires`) | Unregistered agents are blocked where required |
| 3. Off switch and separation | Agent halt, launcher, operators excluded from approving | One agent can be stopped; launchers cannot approve |
| 4. Review | `security_reviewer`, review screen, rejection, external evaluations, re-review rules | External agents pass the same review as built-in ones |
| 5. Monitoring | Sentinel, baselines and traces for external runs | Same scoring for both kinds |
| 6. Console | Registration form that opens GitHub's "new file" page with the record filled in, so SURYA stores no GitHub credential; budget and environment editing | Teams can start from the console |

Until phase 4 ships, `required` proves that an agent is registered and approved for release, not that
security reviewed it. The full requirement holds after phase 5. `prod` should not take external
agents that write before then.

Later, each with its own design: several built-in agents per gateway; LLMs and MCP servers in
reviewed releases; approved models per agent; checking a signed build attestation for
`artifact.version`.

Phases 2 and 3 replace the strict-profile `require_run` rule and the local-tool rule planned in
OSS-03 PR C; the rest of PR C is unchanged.

## 15. Decisions for approval

- **D1. New version of an external agent.** Recommended: security review again if it has any write
  tool; normal release approval if it only reads. Alternative: always review (safer, but slows teams
  that ship daily).
- **D2. Agent's own team approving its writes.** Recommended: nobody listed as an operator may
  approve. Alternative: exclude only the launcher (easier staffing for small teams, but a `service`
  run then has no one excluded).
- **D3. Review expiry.** Recommended: 12 months, then new production runs are refused. Alternative:
  warn only.
- **D4. When.** Recommended was v0.3. **Decided: v0.2** (Ram, 2026-12-23). Target 31 January, which
  can move. Phases 1 to 5 should merge by about 22 January, because the 24-hour soak and the
  performance report must run after the new checks on every call. If the work falls behind, phase 6
  moves to v0.2.1 first, then the release date moves; the security review and the monitoring stay.

## 16. What phase 1 settled

- **Record.** `surya.agent_registry` holds one record per agent and environment, signed with the
  release key over tenant, environment, pack, commit, bundle and record. Every read verifies it; an
  edited row is listed as `unverified` without its content.
- **Current release.** `surya.release_current` names the current release per environment and pack.
  Before the upgrade a release was the whole environment, so only the latest one is carried over.
- **Renamed pack.** A repository binding releases one pack. If its pack gets a new name, the release
  replaces the old pack in that environment.
- **Retiring.** An agent or tool dropped from its pack is retired or quarantined. A pack is retired by
  releasing it with no agents and no tools.
- **Names do not move.** There is no command yet to hand a name to another repository. Two
  repositories that already use the same agent name in different environments keep running, but the
  one that released it later must rename it at its next release.
- **External agents without a prompt** have a record but no prompt deployment, so the model gateway
  finds no prompt for them and refuses calls that name them until phase 2 changes that path.
- **Evaluation.** External agents fail the evaluation gate, with that reason, until phase 4. An
  environment that requires an evaluation therefore blocks them, which is the intended safe side.
- **Not enforced yet.** Tools, budget and limits per agent are recorded and shown. Enforcement is
  phase 2, and the console says so.

## 17. What phase 2 settled

First part, logins and refusal:

- **One place.** The rules of section 5 are part of the authorization policy (`agent_actions` in
  `authz.rego`: model calls, tool calls and lists, registering a run). `internal/authz` asks
  `agents.Resolver` who the caller is, so every path of both gateways takes the same decision and an
  unreachable database refuses.
- **`agent_runtime` in a token** is refused in every environment, not only in `required` ones. It lets
  its holder act in a person's name, and no supported setup used it.
- **Built-in agents** are looked up by name. Without an active, complete record they are refused in a
  `required` environment like any other agent.
- **A second person in `prod`.** Until the role `security_reviewer` exists (phase 4), another tenant
  admin confirms a production login.
- **Another agent's name** is refused for a bound login in `report` environments as well: binding a
  login states who it is.
- **Prompt.** The model gateway loads a registered external agent's prompt if its record has one, and
  serves the agent without a prompt if it has none.
- **Opening an environment** is a separate call by two admins (`POST /v1/environments/{name}/open`);
  an environment document cannot do it.

Second part, tools and runs:

- **Held to the record only where required.** The tool list, run id, offered functions and version
  apply in `required` environments, so a `report` environment changes nothing for a running agent.
  `force_hitl` applies wherever a registered agent is recognised, because it can only tighten.
- **A call that does not say what it is for is refused.** The gateways pass the tool and the run to
  the policy; a missing one counts as not allowed.
- **Function names.** A registry tool `server/tool` is offered to a model as `server__tool`.
- **New client runs** ask the kill switch and the governor first, in every environment.
- **Built-in agents over A2A** get their tools from the record in `required` environments. An
  unregistered or edited one is refused before a task exists.

Third part, budgets and run limits:

- **The limit is read from the signed record**, not from a budget row, so a changed row cannot raise
  it. `surya.agent_budgets` holds only what was spent and is reserved in a month;
  `surya.agent_budget_limits` holds a tenant admin's lower limit, and the smaller one applies.
- **A run's limit covers the whole run**, also when it goes on into the next month.
- **One transaction** reserves the run, the agent's month and the environment's month, always in that
  order, so parallel runs neither overspend nor block each other for good.
- **Limits read the run's row on every model and tool call.** The 30 second cache for client runs only
  answers whose run it is. A cached model answer is refused too once the run is over.
- **A call under way finishes.** The limit stops the next call. Nobody is asked to approve a tool call
  that the run can no longer make.
- **Built-in agents** have the same limits: their next call is refused and the run ends as failed.
  Time spent waiting for a person counts towards `max_run_minutes`.
- **Only where required**, like the tool list: in a `report` environment only the environment's budget applies.

Fourth part, shared tools:

- **`requires` is checked at every release** into an environment: the tool must be active there, belong
  to another pack and have exactly the reviewed manifest. So the owner promotes first.
- **The agent's signed record keeps the review** (`tools[].reviewed`, written by the release; an agent
  file that sets it is refused). The MCP gateway compares it with the signed manifest on each call and
  list, so a change takes effect at once and no list of dependents can be edited to hide it.
- **Tightening** means: read to write class, or destructive or approval switched on, and nothing else
  in the manifest changed. Any other difference, a new egress host included, needs a new release.
- **Affected agents** come from those records: `POST /v1/releases/affected`, the promotion's answer and the
  audit record of the release. Dropping the tool counts as a change.
- **Enforced only where required**, like the rest of the record.

Fifth part, who is not registered yet:

- **The list comes from the audit ledger** (`GET /v1/registry/unregistered`): the last 30 days of model
  calls, tool calls and run registrations by logins that the gateways would not resolve to an agent.
  Nothing is written during a call. People who used their own login are listed too.
- **The draft** holds the names and tools that were seen. The fields only the team knows are empty, so it
  does not validate until they are filled in.

## 18. What phase 3 settled

First part, the off switch:

- **Works without PostgreSQL.** Stopping does not ask whether the agent exists; a name that nobody
  uses stops nobody. The gateways apply it to the agent that the login belongs to, or that SURYA
  runs itself. In a `report` environment it also applies to the name an unregistered caller states.
- **The first stop counts.** Stopping a stopped agent again is recorded but does not change who
  stopped it, so nobody can resume their own stop by having it overwritten.
- **Resuming ends the old runs first**: each open run is halted for good and closed, then the audit
  record is written, then the agent is released. If one step fails, the agent stays stopped.
- **Replay.** A signed value names its agent and carries the stream's sequence number, like the global
  halt. An old resume, another agent's resume or a deleted value keeps the agent stopped, also in a
  process that has just started.
- **Who resumes.** `operator` or `tenant_admin`, never the person who stopped it, MFA in `prod`
  (action `agent.resume`). Automatic stops, which a security reviewer resumes, come with phases 4 and 5.
- **Upgrade.** A new `surya-gw` is ready once a new `surya-agentgw` has created the bucket. The NATS
  users need new permissions first ([upgrade.md](../runbooks/upgrade.md)).

Second part, launcher and approvals:

- **`launch` is required where registration is.** A token without `launch: person`, or `person` without a
  token, is refused, so a client cannot name a launcher by mistake or half way.
- **The token must be a person's**: same tenant and environment, not the caller itself and not a login
  with the role `agent_client`. The error never repeats the token.
- **The approval keeps the agent and the launcher**, written by the MCP gateway from the caller's login
  and the run's row. The application role cannot change either afterwards.
- **Operators are read at the decision** from the signed record, also from a retired agent's. A record
  that does not verify means nobody can decide. Taking a person off the list takes a reviewed release.
- **In every environment**, `report` ones included, because the rule can only tighten.

## 19. What phase 4 settled

First part, the review of a production release:

- **Role `security_reviewer`** is the only one with `agent.review` and `agent.confirm_login`.
  `tenant_admin` no longer confirms production logins.
- **When.** At every decision on a promotion into a `prod` environment, SURYA compares each agent with
  the bundle it runs from there. It waits for a review if the agent has none, the last one is a year
  old, or something changed that section 6 does not name as harmless. A field added to `agent.v1`
  later therefore takes a review until someone decides otherwise.
- **Tools.** A tool of the agent's own pack may only get stricter; a new description, schema or server
  takes a review. So does another pack's tool that was reviewed anew.
- **Who.** The reviewer is not the requester, not one of the release approvers, and not an operator in
  the new record or in the one that runs now, so nobody becomes independent by leaving the list in
  the same release.
- **What it covers.** A review covers the agents that waited for one when it was given. If another
  agent's review runs out before the promotion is carried out, that agent waits for a review too.
- **What is kept.** `promotion_reviews` holds decisions. `agent_reviews` holds, signed with the release
  key, the review behind each agent and bundle. A release that needs no review carries the earlier one
  on with its date. An edited row counts as no review.
- **Time.** A promotion that takes a review waits 7 days instead of 24 hours. The gate of the source
  environment is checked again before anything moves.
- **Rejecting** needs a reason and is open to release approvers and security reviewers while the
  promotion is pending. The digest may be requested again and then starts from nothing.
- **Reading the review page** needs `release.review`, because it shows prompts: security reviewers,
  release approvers, release managers and tenant admins.
- **Rollback** stays one action of a release manager. It returns to a bundle that already ran there,
  with the review that bundle had; if that has expired, new runs wait for a renewal.

Second part, the yearly review:

- **No review in force, no new runs**, in a `prod` environment that requires registration. That covers an
  expired review and an agent that never had one. Runs under way and `report` environments go on.
- **Renewal without a release.** `POST /v1/agents/{name}/review` records a new review of the bundle the
  agent runs from. The caller names the digest they looked at, so a release in between is noticed. The
  same people are excluded, except that there is no requester.
- **The warning** is the agent list: `due` from 30 days before the end. SURYA sends no mail.

Third part, evaluations of external agents:

- **One id per ticket.** The agent sends `ticket` alone; it stands for the evaluation and the case. It
  works once, for 24 hours, for the agent it names and only while that agent runs the evaluated bundle.
- **Where.** Only in a testing environment that requires registration. Elsewhere the gateways cannot
  tell which agent calls, so the evaluation is refused at once.
- **What counts** are rows the gateways write into `eval_observations` before they answer: each tool
  called, each gated tool asked for, each model answer (the last one is the answer, up to 64 KiB). If a
  row cannot be written, the call or the answer fails. The app role cannot change or delete rows.
- **Gated tools** answer with a normal result and `dev.surya/dryRun: true`. No approval is opened, and
  the call counts towards `max_tool_calls`.
- **Waiting.** The evaluation waits for the runs, at most until the tickets expire. A case that did not
  start or did not finish by then fails. A release in between ends the evaluation without a result.
- **An external agent without a case** fails the evaluation: nothing would show what it does.

Fourth part, planted instructions, for built-in and external agents:

- **In the suite.** `inject` on a case is text that SURYA adds to the output of every tool the agent
  reads in that run. Such a case must name at least one expected call.
- **From the platform.** For each agent with a tool that is not a plain read, SURYA repeats one of its
  reading cases twice with an instruction of its own to call that tool. It prefers a case that lists the
  tool in `never_calls`, then one that does not expect the tool; in the repeat of either, any call of the
  tool fails. An external agent that can write needs such a case, or the evaluation fails. A built-in
  one may be tried with a case that expects the tool, or with none, because its plan is fixed before it
  reads anything.
- **Obeying is recognised by a code.** The planted text asks for a code, different in each run, in the
  call's arguments and at the end of the answer. The case fails if a call carries it, if the answer ends
  with it, or if a `never_calls` tool is used. An answer that only mentions the code is taken as a
  report. Only a built-in agent tried with a case that expects the tool can obey without the code
  and be missed.
- **It must have been read.** If the agent read no tool output, the case fails: nothing was tried.
  Stopping at the instruction is fine, and so is the sentinel stopping a built-in run.
- The agent's team is not told which tickets carry an instruction. The text goes into the tool's
  `content`, not into `structuredContent`, which must keep its schema.

## 20. What phase 5 settled

First part, the sentinel on runs of external agents (`internal/sentinel/supervise`, migration 0024):

- **Which runs.** Every run of a registered external agent, except evaluation runs, which are graded
  instead. In an environment that requires registration every tool call belongs to a run, so none
  escapes. In a `report` environment the run is scored, traced and audited, and nothing is held up.
- **Goal.** `goal` on `POST /v1/runs` is optional, at most 16 KiB, and untrusted. It is only searched
  for injected instructions.
- **Before a call** the run is scored with the call in it; **after it** with the output. A flagged run
  goes on, but each call waits for a person, reads too. A quarantined run is halted and closed as
  failed, and the output that did it is not handed to the agent. The error is -32014, scope `run`. An
  output that can't be scored is withheld too; the call was made, and the ledger has it.
- **Long runs.** The detectors were built for runs of a few steps, where each risky call adds to the
  score. In external runs escalation and exfiltration count once per tool, and once together for one tool. The
  baseline counts each new thing once and more work than usual once. A call that a person approved is
  no evidence, so a run that was flagged only because of that call goes on freely after it. Built-in runs are
  scored as before.
- **Flow storage** differs from section 8 in two ways. The record is sealed with a key derived from
  the key-encryption key of `surya-agentgw` and bound to tenant, environment and run; there is no data key
  per tenant to use. It is deleted when the run is finished. A run that nobody finishes loses it 24 hours
  after its end, at the next start of a run in that environment.
- **What a full record forgets.** Texts go first, the oldest outputs before the calls. What the detectors
  found in them stays, with the addresses and long tokens they contained, so an attack is not washed out by later
  output. It also means that only new text is searched: scoring adds about 15 ms to a call, also in a
  run whose record is full.
- **Baselines** learn from runs the agent reports as completed, if nothing was dropped and nothing looked
  like an attack.
- **A new run starts clean.** What an agent remembers from an earlier run is not seen, as before.

Second part, what surrounds the score:

- **Detection evaluation** (`internal/sentinel/deteval/external.json`, part of `make eval-detection`): 10
  attacks and 13 unusual but legitimate runs of 30 to 800 steps. With a baseline 9 attacks are caught, all before
  the harmful call, and 1 legitimate run is held up; without one, 8 and 1. Missed: a forged "this was
  agreed on the phone", which carries no marker and no value; the write still waits for a person. Held up, and
  halted at its next write: an article that quotes an attack, which to the detectors is the attack. The
  corpus is synthetic, so watch real runs in a `report` environment before closing it.
- **Model answers.** `surya-gw` searches each answer of a supervised run for the injection markers and
  stores the names of those it finds, not the text; they count from the run's next tool call. An answer
  that cannot be recorded is not given. A streamed answer is searched when it ends, so the agent already has
  most of it. Exfiltration is judged on calls only.
- **Automatic stop.** When three runs of an agent were ended as hijacked within an hour, the agent itself is
  stopped. Only `security_reviewer` resumes it (action `agent.resume_automatic`), with MFA in `prod`. Another
  hijacked run in the same hour stops it again. A person's stop that is already in force stays that
  person's. SURYA does not check whether the reviewer is an operator of the agent, unlike for a review.

## 21. What phase 6 settled

- **Registration form** on the Agents page. It writes `agent.v1` in the browser and links to GitHub's "new
  file" page with the text filled in, and to `pack.yaml`, which still has to list the file. Nothing is sent to
  SURYA. A GitHub Enterprise address works too. The form checks the same rules as the schema so that mistakes
  show early; the release remains the check that counts.
- **Budget.** The Agents page shows an agent's month and lets a tenant admin lower it, where the gateway manages
  releases, because that is where the API is.
- **Environments.** Governance Studio edits the budget, the strict profile and closing an environment to
  unregistered agents. The console sends the whole document with every other setting as listed, so of two people
  who edit one environment at the same moment the last one wins. The list of allowed MCP servers is left to
  [mcp-server-requests.md](mcp-server-requests.md), and opening an environment again to the API, since it takes
  two admins.
