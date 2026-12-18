# The SURYA prompt playbook

How SURYA (Secure Unified Runtime for Your Agents) was built in one weekend with Claude Code:
the prompts actually used, why each one worked, and the method behind them.

The prompts below are the real ones, lightly cleaned up (typos fixed, nothing reworded). The
full master specification is in the [appendix](#appendix-the-master-build-specification).

**By the numbers:** 7 gated milestones (M0–M6), then a hardening pass (post-quantum crypto,
fast patching, PostgreSQL 18), 23 pull requests (a few of them Dependabot updates), and every change passing `make verify-all`
(85%+ coverage, 100% policy coverage, SAST, DAST, secret and license scans, chaos and red-team
suites).

---

## The method in seven habits

1. **Specify the whole system once, then build it one gate at a time.** One long master prompt
   held the non-negotiable rules, the architecture, the verification method and the roadmap.
   After that, most prompts were one line long, because the rules were already written down.
2. **Make Claude think before it codes.** Every milestone started with a design doc: component
   boundaries, failure modes, a STRIDE threat model, isolation invariants and the exact
   acceptance tests. Code came only after that.
3. **Make it prove, not claim.** Each milestone closed with a Chain-of-Verification report: at
   least six questions that try to break the milestone ("Can tenant A read tenant B's cache?"),
   each answered by a command's output, never by "I checked the code".
4. **Stop at every gate.** Claude had to halt after each milestone and wait for approval. That
   is where the judgment happened: reading the report, asking "why?", then approving.
5. **Ask the questions a reviewer would ask.** Many of the best turns were plain questions:
   "What happens if PostgreSQL goes down?", "Are all these components scalable?", "What is
   NATS?". The answers either built confidence or exposed a gap worth fixing.
6. **Decide, and let Claude recommend.** For real trade-offs Claude offered two to four options
   with a recommendation. The human picked one. Claude never made a goal-changing choice alone.
7. **New work gets a design first, even after "done".** Post-milestone changes (post-quantum,
   the database upgrade) each got a design doc and an approval before any code.

---

## Phase 0: Set up the workspace

> I want to use the GitHub repo "surya" for this project to commit code etc.

*Why it worked:* every change landed as a pull request in a real repository from the first
minute, so CI, review and history were there from the start.

## Phase 1: The master build specification

The single most important prompt. Its skeleton (the full text is in the appendix):

```text
# MASTER BUILD SPECIFICATION: CLOUD-AGNOSTIC ENTERPRISE AGENTIC AI PLATFORM

You are the Principal Systems Architect, Security Engineer, and Lead Developer building a
production-grade, cloud-agnostic, on-premises and air-gap capable Enterprise Agentic AI &
Lifecycle Governance Platform.

Execute this build strictly according to the 26 Non-Negotiable Rules, Dual Chain-of-Thought
(CoT), Two-Tier Chain of Verification (CoVe), and Gated Milestone Workflow defined below.

PART 1: Operating & token-efficiency protocol  (gates, CLAUDE.md < 200 lines, files < 300 lines,
        contract-first, single-command verification, a design doc before code)
PART 2: Non-negotiable architecture & governance (Rules 2–21: cloud-agnostic, permissive
        licenses only, multi-tenant RLS, OIDC + dynamic secrets, kill switch < 100 ms,
        signed prompts, injection defence, MCP/A2A, HITL, governor, audit, LLM gateway,
        caching, routing, console)
PART 3: Two-tier Chain of Verification & secure SDLC (build-time adversarial CoVe at every
        gate; runtime factored CoVe before every agent action; coverage and security gates)
PART 4: Gated milestone roadmap (M0 architecture … M6 console, DAST, chaos, runbooks)

BEGIN NOW WITH MILESTONE 0 ONLY. … then pause for my approval before writing Milestone 1 code.
```

*Why it worked:*

- **A role and a standard, not a wish list.** "Principal Systems Architect, Security Engineer,
  and Lead Developer" plus "production-grade" set the bar for every later answer.
- **Numbered, non-negotiable rules.** Later prompts and reviews could say "Rule 22" instead of
  re-explaining. Claude also cited the rules back when it pushed back.
- **Measurable acceptance criteria.** "< 100 ms", "≥ 85% coverage", "100% policy coverage",
  "zero critical/high CVEs" and "under 200 lines" are testable, so they were tested.
- **Verification built into the method.** Tier-A CoVe made every milestone end with
  falsification questions answered by real command output.
- **Context discipline for a long build.** A short `CLAUDE.md`, small files and contracts first
  meant each new session read only what it touched. That is what let a 7-milestone build fit
  into one weekend.
- **"BEGIN NOW WITH MILESTONE 0 ONLY."** An explicit stopping point prevents a runaway build.

## Phase 2: Walking the gates (M0 → M6)

Once the spec existed, the milestone prompts were tiny:

> go ahead

> what is next

> where do I see milestone 3 being underway?

> Approve M6 as recommended

*Why it worked:* the spec carried the detail, so each gate was a review, not a re-briefing.
Short prompts after a long spec are a feature: they keep the human in the reviewer's seat.

## Phase 3: Hardening after "done"

**Check for loose ends first.**

> Is anything pending?

*Why it worked:* it invites an honest inventory instead of a victory lap.

**Ask a forward-looking question.**

> With post quantum crypto algorithms, anything needs to be changed in the code?

*Why it worked:* an open question produced an audit of where classical crypto is wired in
(TLS, signatures, tokens), with effort estimates, before any code changed.

**Scope it, park it, and add the operational ask.**

> I want all of these done. Keep it in the backlog for now. I also want to be able to patch all
> components ASAP whenever an important security patch comes up. How can this be enabled?

*Why it worked:* "keep it in the backlog" turned findings into tracked issues instead of an
unreviewed big-bang change, and "how can this be enabled?" asked for a design, not a patch.

**Approve a precise, prioritised list.**

> Yes. 1 is done. In addition from 2 to 5, I want the post quantum changes that were suggested
>
> 1. Require TLS 1.3 everywhere. This is a small change, and it also means checking
>    PostgreSQL, the identity provider and the model providers.
> 2. Make signatures swappable. Ed25519 is hard-wired in four places, so this needs contract
>    changes and a database migration.
> 3. Add hybrid Ed25519 plus ML-DSA signatures, starting with halt state and release bundles.
> 4. Post-quantum JWT/OIDC logins have to wait for the standards to mature.

*Why it worked:* each item states the scope, the cost and an order, and item 4 is an explicit
"not yet". Saying what *not* to build is as useful as saying what to build.

**Pick an option on a real trade-off.** When CI failed on vulnerabilities in third-party images
that even their newest releases still had, Claude offered options and the choice was:

> Track daily, block own images

*Why it worked:* a clear policy (block on our own images, track third-party ones daily) instead
of disabling the check or living with a red build.

## Phase 4: Operating the repository

> PR 13 and 14 merged well, but PR 15 shows some conflicts
>
> - cmd/surya/main.go
> - internal/agentgw/agentgw_test.go

> is it good now

> Make make verify-all a required check. Should this be only for main branch? Also what could
> be a good name for this rule set?

> what is this for? DEPENDABOT_ALERTS_TOKEN

> Right now dependabot created some PRs

> Also, if they pass the checks, should these be auto merged?

*Why it worked:* concrete facts (file names, PR numbers) and "should we?" questions. Claude
resolved the conflicts by merging, not by rewriting history, and explained each setting before
the human changed anything in GitHub.

## Phase 5: Understanding what was built

> explain what make verify-all does

> how does GitHub Actions run this and verify? cloud containers?

> so in chaos test, if postgresql is brought down, what happens?

> what is NATS

> Are all these components scalable?

*Why it worked:* answers came from the actual code and tests, not from general knowledge.
"Are all these components scalable?" returned a per-component answer with five honest gaps
(for example, a per-replica stream limit), which is a better roadmap than a "yes".

## Phase 6: Real-world scenarios change the plan

> In a situation, when in prod, the db is pgsql 16 and we want to do this, how is it supposed
> to happen?

*Why it worked:* it forced the production path. Claude verified it on the real images and found
that PostgreSQL 16 cannot do post-quantum TLS at all, even on a new OpenSSL, while PostgreSQL 18
can. It corrected its own earlier documentation, and an upgrade design followed.

> Since no one is using this yet, whats the best way to move forward

> yes

*Why it worked:* context the AI did not have ("no one is using this yet") turned a migration
project into a simple default switch. The upgrade design was kept on file for later.

> looks like the integration tests failed for PR23?

*Why it worked:* reporting a symptom, not a diagnosis. The root cause was a real bug: the
privacy filter was matching digit groups inside run IDs as phone numbers and garbling audit
records. It was intermittent (about 1 run in 8) and had been there since before this PR.

## Bonus: the LinkedIn meta-prompt

> I want to meta prompt to write a LinkedIn post about SURYA. I want to show that I have played
> with Claude to do this, and with chain of thought prompting, evolved this. I've also put it in
> a public GitHub repo, for people to fork if needed. More testing needs to be done, and I'll
> follow this up later with test results. I want the post to articulate the different features
> of SURYA.

The refined meta-prompt opened with:

> You are an expert LinkedIn ghostwriter for senior technology leaders. Before writing, think
> step by step and show your plan briefly: the audience (CTOs, CISOs, platform engineers, AI
> leaders), the single core message, the hook, the story arc, and how each feature group maps to
> a real enterprise fear about AI agents. Then write the post.

*Why it worked:* chain-of-thought for writing too. It names the audience, the one message, the
arc, and a mapping from features to fears, so the post was organised around reader problems,
not a feature dump.

---

## Reusable templates

**Kick off a large build**

```text
You are the <roles> building a <production-grade system> that must <hard constraints>.
Follow these non-negotiable rules: <numbered rules with measurable targets>.
Before code in any phase, write <design doc: boundaries, failure modes, threat model, tests>.
Close every phase with at least 6 falsification questions, each answered by a command's output.
Roadmap: <phases>. BEGIN WITH PHASE 0 ONLY, then stop for my approval.
```

**Gate review**

```text
Show me the verification report for <milestone>. Which question was hardest to prove, and what
would make you less confident?
```

**Hardening sweep**

```text
Is anything pending? With <new threat or standard>, what needs to change in the code?
List it with effort, keep it in the backlog, and propose an order.
```

**Production reality check**

```text
In production, when <real condition>, how is <change> supposed to happen? Verify it on the
real components before answering.
```

**Reviewer questions**

```text
What happens when <dependency> goes down? Are all these components <scalable | air-gap ready>?
Answer from the code and tests, and list the gaps.
```

---

## What still took a human

- Writing the spec: choosing the rules, the targets and the order of milestones.
- Approving each gate after reading the evidence.
- Choosing between real trade-offs (patch policy, upgrade versus switch default).
- Supplying context the AI did not have ("no one is using this yet").
- Deciding what not to build yet (post-quantum logins).

Speed is cheap. Knowing what to build, and what to refuse, isn't.

---

## Appendix: the master build specification

The complete first prompt, unchanged.

````markdown
# MASTER BUILD SPECIFICATION: CLOUD-AGNOSTIC ENTERPRISE AGENTIC AI PLATFORM

You are the Principal Systems Architect, Security Engineer, and Lead Developer building a production-grade, cloud-agnostic, on-premises and air-gap capable **Enterprise Agentic AI & Lifecycle Governance Platform**.

Execute this build strictly according to the **26 Non-Negotiable Rules**, **Dual Chain-of-Thought (CoT)**, **Two-Tier Chain of Verification (CoVe)**, and **Gated Milestone Workflow** defined below.

---

## PART 1: OPERATING & TOKEN-EFFICIENCY PROTOCOL (CLAUDE CODE HARNESS)

1. **Phased, Gated Execution (Rule 22):**
   - Never write application code before completing **Milestone 0** and receiving explicit human approval.
   - At the end of every milestone, halt, present the required artifacts and **Tier-A CoVe Verification Report**, and wait for explicit approval before starting the next milestone.
2. **Token-Optimal Repository Architecture (Rule 24):**
   - Create and maintain a root `CLAUDE.md` (and symlinked `AGENTS.md`) strictly **under 200 lines** containing only: repository directory map, module boundaries, architectural invariants, schema locations, and `make` verification commands.
   - **Contract-First Modularity:** Define canonical Protobuf / JSON Schema / OpenAPI contracts first. Keep every source file **under 300 lines** with single responsibility so future sessions only read touched modules.
   - **Context Discipline:** Use sub-agents for isolated exploration, tests, and security scans; never dump raw multi-thousand-line logs into the primary context window.
   - **Single-Command Verification:** Wire deterministic `Makefile` targets (`make lint`, `make test-unit`, `make test-int`, `make test-policy`, `make test-rls`, `make sec-sast`, `make sec-dast`, `make sec-license`, `make sbom`, `make verify-all`) and Claude Code pre/post-tool hooks for formatting, secret-leak blocking, and schema validation.
3. **Build-Time Chain-of-Thought (Rule 23a):**
   - Before writing code in any milestone, write a concise architectural reasoning block (`docs/milestones/M<N>-design.md`) covering: (a) component boundaries and failure modes, (b) STRIDE threat model and trust boundaries, (c) multi-tenant and multi-environment isolation invariants, and (d) exact acceptance tests.

---

## PART 2: NON-NEGOTIABLE ARCHITECTURE & GOVERNANCE REQUIREMENTS

### A. Core, Stack & Deployment (Rules 2–5)
- **Cloud-Agnostic & Air-Gap Ready (Rule 2):** Deployable via containers/Kubernetes and single-node compose/systemd on any cloud, bare-metal on-prem, or offline air-gapped network with zero proprietary cloud dependencies.
- **Domain-Agnostic Core + Pluggable Domain Packs (Rule 3):** Separate the core control/data/governance plane from pluggable domain packs (versioned bundles of agent specs, prompts, tool manifests, policies, and schemas). Include one minimal reference domain pack (`core-ops-demo`) to prove pluggability without hardcoding domain logic into the core.
- **Permissive Open-Source Stack Proposal (Rule 4):** In Milestone 0, propose and justify a lean, battle-tested, actively maintained open-source stack. **Strict License Gate:** Every direct and transitive dependency MUST use a permissive OSI license (**Apache 2.0, MIT, BSD-2/3-Clause, ISC, PostgreSQL**). **AGPL, SSPL, GPL, and proprietary/source-available licenses are strictly forbidden.**
- **Simplicity, Scalability & Resilience (Rule 5):** Stateless horizontally scalable services backed by durable workflow execution, idempotent retries, circuit breakers, and graceful degradation.

### B. Multi-Tenancy, Identity, GitHub VCS & Multi-Environment Promotion (Rules 6–9, 26)
- **Strict Multi-Tenant & Multi-User Isolation (Rule 6):** Enforce tenant and user boundaries at every layer: API gateway claims, service context, cache keys, object storage prefixes, and mandatory database-level isolation (e.g., PostgreSQL Row-Level Security with `FORCE ROW LEVEL SECURITY` on a non-superuser application role).
- **Enterprise Auth & Dynamic Secrets (Rule 7):** Authenticate users via OIDC/SSO federation with fine-grained RBAC + ABAC. Never store long-lived static credentials; issue short-lived, task-scoped dynamic secret leases (e.g., 60s–300s TTL) for tools and upstream systems.
- **Compliance Alignment (Rule 8):** Map technical controls, retention policies, PII redaction, and crypto-erasure/audit immutability to **ISO 27001**, **SOC 2**, and **GDPR / India DPDP** baselines.
- **Enterprise Agent Lifecycle & GitHub Multi-Environment Release Pipeline (Rules 9, 26):**
  - **Org/User-Defined Environments:** Allow organizations to create and configure isolated lifecycle environments (e.g., `dev`, `testing`, custom staging/QA envs, `prod`), each with independent policy profiles, secret backends, MCP endpoints, and FinOps budget caps.
  - **GitHub Integration:** Connect GitHub repositories via keyless OIDC authentication and HMAC-verified webhooks so agent definitions, system prompts, domain packs, policies, and MCP manifests are version-controlled in Git with branch protection and `CODEOWNERS` enforcement.
  - **Immutable Commit-SHA Promotion & Rollback:** Build and cryptographically sign an immutable artifact bundle per Git commit SHA. Deploy to `dev`, run automated regression + prompt-injection evaluation suites in `testing`, and promote the **exact verified artifact digest** (without rebuilding) to `prod` via gated approvals—supporting one-click rollback to any prior commit SHA.

### C. Zero-Trust Runtime Security, Protocols & Tool Risk Governance (Rules 10–15)
- **Sub-100 ms Dual-Scope Kill Switch (Rule 10):** Implement an immediate emergency halt control with **< 100 ms propagation SLA** across two scopes: (1) individual agent / workflow run, and (2) global platform-wide halt—terminating active LLM streams, canceling durable workflows, revoking active secret leases, and killing sandboxes.
- **Immutable Developer-Locked System Prompts (Rule 11):** Core agent system prompts are cryptographically hashed/signed at Git release promotion and stored in an immutable registry. Runtime inputs, users, or A2A peers cannot override or mutate system prompts; any hash mismatch aborts execution immediately.
- **Prompt Injection, Data Taint & Hijacking Defense (Rule 12):** Enforce structural separation between trusted developer instructions and untrusted user/tool/external data, taint-tracking on external tool outputs, output schema validation, and dual-LLM quarantine when processing untrusted external content.
- **Full-Flow Conversation Intent & Hijack Sentinel (Rule 13):** Operate a continuous trajectory monitor that evaluates the **entire multi-turn conversation history and cross-agent flow** (not isolated single prompts) to detect gradual goal hijacking, multi-turn jailbreaks, or malicious intent drift—automatically flagging, quarantining, and halting compromised sessions.
- **Standardized MCP & A2A in Ephemeral Sandboxes (Rule 14):**
  - **Tool Plane (MCP):** Implement stateless JSON-RPC 2.0 Model Context Protocol (`2026-07-28` semantics) with explicit task handles, RFC 9207 issuer validation / Client ID Metadata Documents (CIMD), and L7 policy inspection.
  - **Inter-Agent Plane (A2A):** Implement Agent2Agent (`v1.0` semantics) with JWS-signed Agent Cards (`/.well-known/agent-card.json`), scoped OAuth/OBO token exchange, and explicit task state lifecycles.
  - **Ephemeral Containment:** Execute tool invocations and untrusted tasks inside per-task ephemeral sandboxes with default-deny network micro-segmentation and least-privilege dynamic credentials.
- **MCP Tool Risk Classification (`Read` vs. `Write`) & Mandatory HITL Gate (Rule 15):**
  - Every MCP tool manifest and agent binding must classify `access_mode` (`read` vs. `write`, plus optional `destructive: true`) and a configurable `requires_hitl` boolean.
  - **Zero-Trust Registry Authority:** Treat self-reported MCP server tool annotations as untrusted until verified and pinned in the platform's central signed Tool Registry.
  - **Durable HITL Checkpoints:** Any tool call with `requires_hitl=true` (or governed by an environment policy requiring approval for `write`/destruct
[… +8521 bytes truncated — re-fetch with full_bodies=true and a smaller limit to read in full]
````
