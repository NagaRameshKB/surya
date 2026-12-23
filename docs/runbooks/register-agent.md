# Register an agent

Every agent has one record: who owns it, what it is for, which tools it may use and what it may
spend. The record is a file in the team's Git repository, released like any other change. Design:
[agent-registration.md](../design/agent-registration.md).

**What works today (phase 1):** records, several teams per environment, and the agent list in the
console. The gateways do not yet enforce tools, budgets and limits per agent, and do not yet refuse
unregistered agents.

## 1. Write the record

One file per agent under `agents/` in the team's pack:

```yaml
apiVersion: surya.dev/v1
kind: Agent
name: refund-assistant
runtime: external                 # leave out for an agent that SURYA runs
purpose: Reads refund requests and proposes refunds under human approval.
owner:
  team: payments
  contact: payments-oncall@example.com
  operators: [u-1042]             # login subjects of the people who build or launch it
tools:
  - tool: refunds/read
  - tool: refunds/issue
    force_hitl: true              # always ask a person first
budget: {monthly_limit_micro_usd: 200000000, per_run_limit_micro_usd: 2000000}   # $200, $2
limits: {max_run_minutes: 60, max_tool_calls: 200}
# External agents only:
local_tools: [calculate_tax]      # tools it runs itself; SURYA does not control them
artifact:
  version: "sha256:4f1c..."       # image digest or commit that was reviewed
  review_url: https://github.com/acme/refunds/pull/88
```

An agent that SURYA runs also needs `system_prompt: {ref: prompts/<file>.md}`. List the file in
`pack.yaml`, and make sure `CODEOWNERS` names an owner for it.

## 2. Check it

```
surya release bundle --pack <dir> --repository <owner/repo> --repository-id <id> --commit <sha> --out /dev/null
```

It names any missing field. The draft check in the console's Governance Studio does the same.

## 3. Release it

Merge to the bound branch. The release workflow uploads the bundle, SURYA deploys it to the entry
environment, and the agent appears under **Agents** in the console. Promotion moves the same record to
the next environment. An environment that requires an evaluation blocks packs with external agents
until SURYA can evaluate them (phase 4).

## Several teams in one environment

Each team binds its own repository. A release changes only the team's own pack.

| Message | Meaning | What to do |
|---|---|---|
| `the agent name "x" belongs to another repository` | Names are unique in the tenant | Pick another name |
| `the tool "s/x" is already released here by pack "p"` | Two packs cannot release one tool into one environment yet | Let one pack own it, or use another tool name |
| `agent "x" is not registered: missing ...` | The record is incomplete | Add the fields |

To retire an agent, remove its file and release. To retire a whole pack, release it with empty
`agents` and `tools` lists.

## Agent states in the console

| State | Meaning |
|---|---|
| registered | Complete record, signature verified |
| unregistered | Released before registration existed, or the record is incomplete. Release it again with the fields above |
| retired | No longer in its pack |
| unverified | The stored row was changed outside a release. Its content is hidden; treat it as an incident ([incident-response.md](incident-response.md)) and release the pack again |
