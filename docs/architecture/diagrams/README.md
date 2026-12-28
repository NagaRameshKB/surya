# SURYA diagrams

Three views of SURYA, drawn from the code on `main` (December 2026). The PNGs are for the
README and for sharing; the SVGs are the same images as vector graphics. The Python in
[`src/`](src/) generates both, and the Mermaid versions below are plain-text equivalents that
GitHub renders and anyone can edit in a pull request.

| View | What it answers | Files |
|---|---|---|
| Architecture | What SURYA is, and which concerns sit where | [PNG](architecture.png) · [SVG](architecture.svg) |
| Components | Which binary and package does what, and what they talk to | [PNG](components.png) · [SVG](components.svg) |
| Request flow | What happens when an agent calls an irreversible MCP tool | [PNG](request-flow.png) · [SVG](request-flow.svg) |

## Architecture

![SURYA architecture](architecture.png)

```mermaid
flowchart LR
  subgraph who["Who acts"]
    apps["Apps and people<br/>(start a run over A2A)"]
    own["Your own agents<br/>(any framework)"]
    ops["Operators and reviewers<br/>(SURYA console)"]
    gh["GitHub<br/>(webhooks, Actions OIDC)"]
    peerIn["Peer agents<br/>(inbound A2A)"]
  end

  subgraph surya["SURYA runtime: surya-gw + surya-agentgw"]
    direction TB
    subgraph id["1. Every request"]
      oidc["Sign-in (OIDC, RFC 9207)"] --> ctx["Request context<br/>tenant, env, user, roles, trust"] --> opa["Policy (OPA)<br/>RBAC + ABAC, env profile"]
    end
    subgraph dp["2. Data plane"]
      llm["LLM gateway<br/>signed prompts, budget, router, cache"]
      mcp["MCP gateway<br/>signed tool risk, schema, approvals, leases"]
      a2a["A2A gateway<br/>signed card, delegation checks"]
    end
    subgraph cp["3. Control plane"]
      orch["Orchestrator<br/>Temporal AgentRun, CoVe"]
      quar["Quarantine reader<br/>dual-LLM, bounded JSON"]
      hitl["Human approval<br/>exact args, single use"]
      rel["Releases and environments<br/>signed bundles, same digest"]
    end
    subgraph sup["4. Supervision"]
      sent["Sentinel + baselines"]
      gov["Governor"]
      ks["Kill switch, under 100 ms"]
    end
    subgraph rec["5. Records"]
      reg["Signed registries"]
      aud["Audit ledger<br/>hash chain, audit before act"]
      sec["Secret leases 60-300 s"]
      tr["Decision traces (OTel)"]
    end
    id --> dp
    ks -. halt .-> dp
  end

  subgraph touch["What they touch"]
    models["Models: vLLM, Ollama, llama.cpp,<br/>OpenAI-compatible, Anthropic"]
    tools["MCP tool servers<br/>(optional gVisor/Kata sandbox)"]
    peerOut["Peer agents (outbound A2A)"]
  end

  who --> id
  dp -- "TLS 1.3 + ML-KEM" --> touch

  subgraph infra["Runs on"]
    pg[("PostgreSQL 18<br/>RLS, pgvector")]
    nats[("NATS JetStream<br/>halt KV, telemetry")]
    temporal[("Temporal")]
    idp[("OIDC IdP")]
    otel[("OTLP collector")]
  end
  surya --- infra
```

## Components

![SURYA components](components.png)

```mermaid
flowchart LR
  sdk["Agent apps and SDKs"] --> gwapi
  sdk --> mcpgw
  req["Run requesters, peer agents"] --> a2agw
  ops["Operators and reviewers"] --> hitl & ksapi & console
  gh["GitHub"] --> release
  admin["Platform admin"] --> cli

  subgraph gw["surya-gw (cmd/surya-gw)"]
    gwapi["llmgw/httpapi<br/>POST /v1/chat/completions"] --> gwz["authz + killswitch"] --> prm["registry/prompts"] --> cache["llmgw/cache"] --> gbr["governor, budget, router"] --> gaud["audit"] --> fo["llmgw failover + providers"]
  end

  subgraph agw["surya-agentgw (cmd/surya-agentgw)"]
    mcpgw["mcpgw<br/>POST /mcp/{server}"]
    a2agw["a2agw<br/>/message:send, /tasks"]
    hitl["orchestrator/hitl<br/>/v1/approvals"]
    ksapi["killswitch<br/>/v1/halts"]
    env["envmgr<br/>/v1/environments"]
    release["release, release/eval<br/>/v1/github, /v1/releases"]
    console["console + web/dist<br/>/console/"]
    subgraph worker["Temporal worker"]
      run["orchestrator.AgentRun<br/>Plan, Guard, CallTool, Quarantine, Draft, CoVe"]
      sentinel["sentinel + sentinel/baseline"]
      q["orchestrator/quarantine"]
      ellm["embedded llmgw"]
      eval["release/eval.EvalRun"]
    end
    subgraph bg["Background"]
      ctl["killswitch.Controller"]
      enf["killswitch.Enforcer"]
      bus["governor.Bus"]
      reap["sandbox reaper"]
      tel["telemetry -> OTLP"]
    end
    a2agw -- "start run" --> run
    hitl -. "decision signal" .-> run
    run -- "CallTool (in process)" --> mcpgw
    run --> sentinel & q & ellm
  end

  subgraph cli["surya (cmd/surya)"]
    cmds["db migrate, db create-tenant,<br/>keys generate, tls check, release bundle"]
  end

  subgraph shared["Shared libraries"]
    libs["tenancy, authn, authz, audit, secrets,<br/>registry/*, killswitch/plane, telemetry,<br/>tlspolicy, httpx"]
  end

  gw & agw & cli --> pg[("PostgreSQL 18")]
  gw & agw --> nats[("NATS JetStream")]
  agw --> temporal[("Temporal")]
  gw & agw --> idp[("OIDC IdP")]
  fo & ellm --> models[("Model servers")]
  mcpgw --> mcps[("MCP tool servers, peer agents")]
  enf & reap --> k8s[("Kubernetes API")]
  tel --> otlp[("OTLP collector")]
```

## Request flow: an irreversible MCP call

![One irreversible tool call, step by step](request-flow.png)

```mermaid
sequenceDiagram
  autonumber
  participant R as Agent run (orchestrator.AgentRun)
  participant G as MCP gateway (mcpgw)
  participant C as Checks (registry, killswitch, governor, OPA)
  participant H as Human approval (orchestrator/hitl)
  participant A as Audit and secrets
  participant T as MCP tool server

  Note over R: Plan with the signed prompt. Sentinel scores the run so far.
  R->>G: tools/call crm/delete_customer, on behalf of the requester
  G->>C: signed manifest says destructive, args checked against schema, hashed
  C-->>G: not halted, governor admits, OPA allows a write here
  G->>H: no approval yet: open one (tool, args SHA-256, requester, run)
  G-->>R: approval required + approval id (nothing has happened)
  Note over R: Durable pause, times out if nobody answers
  Note over H: Reviewer sees exact args, not their own request, MFA in prod
  H-->>R: approved: signal the run
  R->>G: same call + approval id
  G->>H: consume: same tool, args hash, requester, not expired, single use
  G->>A: append tool.call to the hash chain (fails: stop)
  G->>A: lease a 60 s credential scoped to run, tool, server
  G->>T: forward over TLS 1.3 + ML-KEM, bound to the run
  T-->>G: result
  G->>A: revoke lease, append tool.result (result SHA-256)
  G-->>R: result marked trust = tool_output
  Note over R: Sentinel scores again, quarantine reader extracts bounded JSON facts
```

At any step a run halt cancels the upstream call, revokes the lease, cancels the workflow and
deletes sandbox pods. If the registry, policy, approval store, audit ledger or credential broker
is unavailable, the call is refused.

## Where each claim comes from

| Claim in the diagrams | Code |
|---|---|
| Two services, which routes each serves | `cmd/surya-gw/main.go`, `cmd/surya-agentgw/main.go`, `internal/agentgw/build.go` |
| LLM call order: authz, halt, prompt, cache, governor, budget, router, audit, failover | `internal/llmgw/invoke.go` |
| MCP call order: registry, schema, halt, governor, OPA, approval, audit, lease, forward | `internal/mcpgw/call.go` |
| Approval must match tool, args hash, requester, run and expiry; single use | `internal/orchestrator/hitl/consume.go` (`Consume`) |
| Reviewer cannot approve their own request; prod needs MFA | `policy/rego/surya/authz/authz.rego` |
| Run steps, durable approval wait, sentinel thresholds, quarantine | `internal/orchestrator/workflow.go`, `guardflow.go`, `quarantine/` |
| Halt effects: cancel run, revoke leases, delete sandbox pods; governor suspensions | `internal/agentgw/halts.go`, `docs/milestones/M4-design.md` |
| Sandbox: spec, kill on halt and reaper (launch needs gVisor/Kata nodes) | `internal/sandbox/` |
| Services in a single-node install | `deploy/compose/compose.yaml` |

## Rebuilding

```sh
python3 docs/architecture/diagrams/src/build.py          # SVGs
python3 docs/architecture/diagrams/src/build.py --png    # SVGs + PNGs (needs node + playwright)
```

The layout uses the Inter font; install it before rendering PNGs, or text widths will drift.
