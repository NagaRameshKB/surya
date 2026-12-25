# Design: a business vocabulary for policies and approvals

Status: approved by Ram on 2026-12-25 (PR #127), decisions D1 to D4 as recommended: v0.3, rules only
tighten.
Requested by Ram on 2026-12-25. Builds on `agent-registration.md` (packs, reviews, signed records).

In short: a domain pack may name the business things its tools act on, such as a refund, and say which
tool inputs hold the amount and the customer. Rules can then use those names, and an approver reads
"Create refund: ₹80,000.00, customer C-123" above the raw arguments. It is a small dictionary, not an
ontology platform.

## 1. Today

Checked in the code on `main` at 526a263:

| # | Finding | Where |
|---|---|---|
| F1 | The policy is told the tool's name and risk, never the call's arguments. No rule can depend on an amount. | `authz.Resource`, `mcpgw/call.go` |
| F2 | **Every call that is not a read already asks a person**, whatever its size (invariant 5). A ₹50 refund and a ₹80,000 refund are treated alike. | `Tool.Gated` |
| F3 | Reads are never held back by what they ask for. Reading one customer and exporting all of them look the same. | `Tool.Gated` |
| F4 | An approver sees the tool's name and its arguments as JSON. Whether `amt: 8000000` is rupees or paise is not shown. | `web/src/views/Inbox.tsx` |
| F5 | The policy's `requires_hitl` answer is not used by the MCP gateway, which works it out from the tool and the agent's record. The results agree today because every write is held anyway. | `mcpgw/call.go` |
| F6 | A pack may list `policies/*.rego`. The schema accepts them, but **nothing loads or runs them, and nobody is told**. | `domainpack.v1`, `contracts/pack.go` |

F2 matters for the example that started this, "refunds above ₹50,000 need approval": today all refunds
do. So a rule can add to that (refuse a refund above a limit) but does not make small refunds
automatic. Making them automatic would weaken invariant 5 and is decision D1.

## 2. Goals and non-goals

Goals:
1. A pack can refuse a call, or hold a read for a person, because of the business values in it.
2. An approver sees what a call means in business words, with the right unit and currency.
3. A rule can only make SURYA stricter. No rule allows what is refused or held today.
4. Packs without a vocabulary behave exactly as before, with the same digests.

Non-goals: storing business data or relationships between records; looking up a customer's name;
importing OWL/RDF or a vendor's ontology (such a service can be connected as an MCP server); totals over
several calls (section 6); classifying what tools return; A2A peers, whose input is free text; one
vocabulary shared by several packs (decision D3).

## 3. What a team writes

One new file per pack, listed in `pack.yaml` as `vocabulary: vocabulary.yaml` (new schema
`vocabulary.v1`):

```yaml
apiVersion: surya.dev/v1
kind: Vocabulary
objects:
  refund:
    label: Refund
    actions: [create, cancel]
    fields:
      amount: {type: money, label: Amount}
      customer: {type: id, label: Customer}
rules:
  - name: refund-limit
    when: {object: refund, action: create, field: amount, above: {value: "50000.00", currency: INR}}
    then: refuse
    reason: Refunds above ₹50,000 are made by the finance team.
```

Each tool's manifest says what it acts on (new optional field in `toolmanifest.v1`):

```yaml
acts_on:
  object: refund
  action: create
  fields:
    amount: {input: /amt, unit: minor, currency: INR}   # amt is in paise
    customer: {input: /customer_id}
```

- **Field types:** `money`, `number`, `text`, `id`, and `count` (the number of items in a list).
- **Conditions:** one field with one of `above`, `below`, `is`, `is_not`, `one_of`, `not_one_of`. Several rules
  may apply to one call. There are no expressions, functions or wildcards, so a reviewer can read every
  rule. Rules are data and packs stay data-only.
- **Outcomes:** `refuse` or `ask` (a person must approve). If both match, `refuse` wins. There is no
  `allow`. `ask` on a write changes nothing, since a write asks already, but it names the reason.
- **Money:** an amount is an integer in the smallest unit or a decimal, as the manifest says. It is
  compared exactly, never as a floating-point number. The currency is fixed in the manifest or read from
  another input.
- **Inputs:** a path through objects (`/order/amount`). Paths into list items are not supported.
- **Limits:** 64 objects, 32 fields per object, 128 rules per pack.

### Checks at release

`contracts.LoadPack` refuses a pack when:
- a tool names an object, action or field that the vocabulary does not have;
- an input path is not in the tool's `input_schema`, or its type does not fit the field;
- **a rule uses a field that a tool with the same object and action does not map, or that is not a
  required input of that tool.** Otherwise the rule would silently not apply to that tool;
- a rule applies to no tool at all.

A new bundle that lists `policies/*.rego` is refused with a clear message (closes F6). Bundles already
stored stay deployable.

## 4. How it is enforced

1. **Release.** `materialize` adds to each manifest the labels and rules that apply to it, in a field
   `meaning` that only a release may set (like `reviewed` on an agent's tools), then signs it. The
   gateway reads one signed record, as today, with no extra query.
2. **Call.** The gateway validates the arguments, then takes the mapped values from the validated,
   canonical form, the same bytes that are approved and forwarded.
3. **Policy.** Values and rules go to OPA as `input.call`. `authz.rego` adds a `deny` reason for a
   matching `refuse` and sets `requires_hitl` for a matching `ask`. The gateway starts to use
   `requires_hitl` (closes F5), in addition to its present checks.
4. **Doubt counts as a match.** If a value is missing, has the wrong form or is in another currency than
   the rule, the rule matches. An error in the evaluation refuses the call (invariant 6).
5. **Answer.** A refused call gets "not permitted" with the rule's name and reason, both from the signed
   pack. The audit ledger records the rule names and the manifest digest, but not the values.

Built-in agents meet the same rules, because their tool calls go through the same gateway. In evaluation runs, a read
that is held counts as proposed and is not carried out, as for writes.

**Changing rules.** A change to a tool's meaning needs a new security review unless it only adds rules:

| Change | New security review |
|---|---|
| Rule added | No, it is only stricter |
| Rule removed or changed, including its limit | Yes |
| `acts_on`, a unit, a currency or a label changed or removed | Yes |

`Tool.Fits` and the reviewed copy of another pack's tool follow the same table, so a team that uses the tool is
not cut off by an added rule.

**Upgrades.** A gateway from before this change ignores `meaning`. Release a pack with rules only after
every `surya-agentgw` replica is upgraded; the runbook and release notes say so.

## 5. What an approver sees

> **Create refund**
> Amount: ₹80,000.00 · Customer: C-123
> *Asked because:* every write needs approval

- The exact arguments and their digest stay visible below. The approval still binds to the digest, not
  to this text.
- The heading and labels come from the signed pack. The values come from the agent, are untrusted, and
  are shown as plain text with control characters removed and a length limit. SURYA does not claim that
  C-123 exists.
- The labels, paths and matching rules are stored with the approval when it is requested (new column on
  `hitl_approvals`), so a later release does not change what the approver reads. The values are not
  copied: they are read from the stored arguments, and only for those who may already see them.
  Everyone else sees labels without values.
- A tool without `acts_on` looks as it does today.
- The security review screen lists the rules per tool in the same words, and names tools that have no
  `acts_on`.

## 6. What this cannot do

- **It checks what is sent, not what the tool does.** A tool that ignores its `amount` input is not
  caught.
- **Limits are per call.** Two refunds of ₹40,000 pass a ₹50,000 limit. Each still asks a person today.
  Totals per day or customer need a counter that survives restarts and are a later design.
- **A wrong mapping gives a wrong rule.** If a team writes rupees where the tool expects paise, the limit is off
  by a hundred. The security reviewer sees the unit, and a pack should have an evaluation case for each limit.
- **A tool that is not mapped has no rules.** SURYA cannot know that `do_payment` is a refund. It can
  only show the reviewer that the tool has no business meaning.

## 7. Threats and tests

| Threat | Control | Proof (each fails without its change) |
|---|---|---|
| Rule used to loosen something | No such outcome exists; rules only add to `deny` and `requires_hitl` | Rego tests; property test: with any rule, a call is never treated more loosely than without |
| Amount written to slip past a limit (`5e4`, `50000.001`, text, negative, very long) | Exact comparison on the canonical value; doubt counts as a match | Unit and fuzz tests; DAST |
| Another currency | Counts as a match | Rego tests |
| Rule that silently applies to nothing | Release checks in section 3 | `contracts` tests, one per check |
| Team removes a rule quietly | New security review; `CODEOWNERS` covers the file | `review` tests |
| Row edited in the database | Signature on every read, as today | Tamper test |
| `meaning` written by hand in a manifest | Refused; only a release sets it | `contracts` test |
| Agent puts misleading text into a value | Plain text, fixed layout, exact arguments below | Browser test |
| Values shown to someone who may not see them | Only labels are stored; values follow the existing check | `hitl` test |
| Injected instruction asks for a refund above the limit | Refused by the gateway | Red-team probe |

`core-ops-demo` gets a small vocabulary (service, restart) and a rule, so the quick start shows it. The
cost per call is measured in `test/bench`; it is not known yet.

## 8. Delivery

| Part | Content | Size | True afterwards |
|---|---|---|---|
| A. Words | `vocabulary.v1`, `acts_on`, release checks, F6 | M | A pack with a wrong mapping cannot be released |
| B. Rules | `meaning` in the signed manifest, `input.call`, Rego, review rules, red-team and DAST cases | L | Rules are enforced on every call |
| C. People | Approval text, review screen, demo pack, runbook | M | Approvers read business words |

Sizes as in `v0.2-plan.md`: M 3 to 5 days, L 1 to 2 weeks; 2 to 4 weeks in all. A, B and C go in this order.
Nothing here is needed for v0.2.

## 9. Decisions (approved as recommended)

- **D1. May a rule let small writes through without a person?** Recommended: no, not in this design. Rules
  only tighten. Alternative: allow it up to a limit ("refunds under ₹500 run on their own"). It would save
  approvers the most work, but it changes invariant 5 and needs its own design, with daily totals,
  so that many small calls cannot add up to a large one.
- **D2. How rules are written.** Recommended: the short fixed form in section 3. Alternative: let packs
  ship Rego. More powerful, but it runs pack code inside the policy engine and few reviewers can read it.
- **D3. Scope of a vocabulary.** Recommended: one per pack; "refund" in two packs is two separate things.
  Alternative: one per environment, kept by a tenant admin, so a rule covers every team's tools. Better
  for company-wide limits, but it needs a shared owner and a review path. It can be added later.
- **D4. When.** Recommended: v0.3 (due 2027-03-14), after MCP server requests, and the first item to move
  to a later release if v0.3 gets tight, because no adoption requirement depends on it.
