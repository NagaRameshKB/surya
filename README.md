# SURYA

**S**ecure **U**nified **R**untime for **Y**our **A**gents

[![License](https://img.shields.io/badge/License-Apache_2.0-blue.svg)](LICENSE)
[![Deployment](https://img.shields.io/badge/Deployment-Air--Gapped_%7C_On--Prem_%7C_K8s-10b981.svg)](#deployment-topologies)
[![Security](https://img.shields.io/badge/Security-Zero--Trust_Runtime-ef4444.svg)](#zero-trust-security-architecture)
[![Operations](https://img.shields.io/badge/ITIL-Full_Lifecycle_Automation-6366f1.svg)](#full-lifecycle-itil--infrastructure-automation)

**SURYA** is a self-hosted, cloud-agnostic Agentic AI runtime engineered for autonomous IT infrastructure and service operations. Built entirely on permissive open-source primitives with zero SaaS or vendor lock-in, SURYA deploys identically across air-gapped data centers, on-premises estates, and multi-cloud Kubernetes clusters.

---

## Why SURYA?

Most enterprise AI tools require shipping sensitive infrastructure telemetry to a black-box SaaS cloud, demand broad long-lived service-account credentials, and rely on probabilistic prompts to avoid destructive commands at 3:00 AM.

SURYA is engineered for the opposite reality:

* **100% Perimeter Sovereignty:** Model inference, telemetry pipelines, state caches, and tool execution remain inside your own network boundary—with full offline support for air-gapped environments.
* **Zero Standing Privileges:** Agents never hold static admin tokens. Every tool invocation receives task-scoped credentials with a 60-second TTL inside an isolated `IP:Port` micro-segment.
* **Deterministic Guardrails Over Model Trust:** Gateway-enforced immutable constitutions and dual-LLM telemetry quarantine prevent prompt injections and unauthorized mutations before a single command executes.

---

## Core Capabilities

### Zero-Trust Security Architecture

| Control Layer | Mechanism | Operational Guarantee |
| :--- | :--- | :--- |
| **Delegation Governance** | Cryptographic Scope Intersection | Enforces strict least-privilege intersection across every human-to-agent and agent-to-agent handoff. |
| **Network Containment** | Task-Scoped `IP:Port` Micro-Segmentation | Isolates each tool execution inside an ephemeral network policy restricted to exact target endpoints and ports. |
| **Identity & Access** | 60-Second Just-in-Time (JIT) Credentials | Mints short-lived, single-task credentials that automatically expire upon task completion or timeout. |
| **Prompt Injection Defense** | Dual-LLM Telemetry Quarantine | Sanitizes untrusted logs, alerts, and ticket payloads in an isolated reader plane before reaching decision agents. |
| **Policy Enforcement** | Gateway-Enforced Immutable Constitutions | Evaluates every proposed action against signed, version-controlled policy rules that agents cannot override. |

### Observability, Resilience & Performance

* **Live Plan-vs-Execution Swarm Observability:** Inspect multi-agent reasoning plans side-by-side against real-time execution traces, policy verdicts, and network flows.
* **Automated 60-Second Post-Change Rollbacks:** Continuously verifies post-change health probes and triggers deterministic state reversion within 60 seconds if SLOs degrade.
* **Sub-100ms Multi-Layer Kill Switch:** Immediately halts individual agents, swarms, or cluster-wide execution planes at the gateway, network, and runtime layers in under 100 milliseconds.
* **3-Tier State-Aware Caching:** Deduplicates topology lookups, diagnostic queries, and deterministic runbook steps to cut inference latency and token overhead while preserving strict audit logs.

### Full-Lifecycle ITIL & Infrastructure Automation

SURYA coordinates specialized agents across core enterprise IT domains:

* **Incident & Problem Management:** Automated alert correlation, root-cause diagnostics, blast-radius analysis, and self-healing remediation.
* **Change Management:** Pre-change risk validation, maintenance-window enforcement, canary execution, and automated rollback verification.
* **CMDB & Knowledge Management:** Real-time configuration drift reconciliation, dependency mapping, and verified runbook synthesis from resolved incidents.
* **Patching & Capacity Operations:** Zero-downtime fleet patching orchestration, CVE prioritization, and predictive resource right-sizing.

---

## Deployment Topologies

SURYA runs on permissive open-source foundations (Kubernetes, eBPF/CNI network policies, OpenTelemetry, OCI containers, and open-weight local model runners) with zero proprietary dependencies:

1. **Air-Gapped Data Centers:** Offline bundle installation (`surya-oss-primitives.tar.gz`) using local vLLM / Ollama / llama.cpp endpoints and internal container registries.
2. **On-Premises & Sovereign Private Clouds:** Single-binary or Helm deployment across bare-metal Linux hosts, OpenStack, or on-prem Kubernetes distributions.
3. **Multi-Cloud Kubernetes:** Unified control plane spanning EKS, AKS, GKE, and OpenShift with identical policy constitutions and cross-cluster audit trails.

---

## Quickstart

### Prerequisites

* Kubernetes `v1.28+` (or Linux kernel `5.15+` with eBPF support for standalone host mode)
* `helm v3.14+` and `kubectl`
* Local or private OpenAI-compatible inference endpoint (e.g., vLLM, Ollama, TGI)

### 1. Install the `surya` CLI

```bash
curl -fsSL [https://get.surya.dev/install.sh](https://get.surya.dev/install.sh) | sh
surya version
```

### 2. Initialize the Control Plane

For standard connected clusters:

```bash
surya init \
  --runtime kubernetes \
  --namespace surya-system \
  --inference-endpoint [http://vllm-internal.ai-infra.svc:8000/v1](http://vllm-internal.ai-infra.svc:8000/v1)
```

For completely offline, air-gapped environments:

```bash
surya init \
  --mode airgapped \
  --runtime kubernetes \
  --bundle ./surya-oss-primitives.tar.gz \
  --registry registry.internal.corp:5000
```

### 3. Define an Immutable Policy Constitution

Create `constitutions/prod-itil-guardrails.yaml`:

```yaml
apiVersion: surya.io/v1alpha1
kind: Constitution
metadata:
  name: prod-itil-guardrails
  immutable: true
spec:
  delegation:
    requireCryptographicIntersection: true
    maxDelegationDepth: 2
  credentials:
    mode: ephemeral-jit
    maxTTL: 60s
  network:
    defaultAction: deny
    microsegmentation: task-scoped-ip-port
  quarantine:
    dualLLMTelemetrySanitization: enabled
  safety:
    autoRollbackWindow: 60s
    requireHumanApprovalFor:
      - "change.risk == 'high'"
      - "target.tier == 'tier-0'"
```

Verify and sign the constitution before deployment:

```bash
surya policy verify ./constitutions/prod-itil-guardrails.yaml
```

### 4. Deploy an Autonomous Agent

```bash
surya agent deploy incident-responder \
  --scope "cluster:eu-prod,namespace:payments-core" \
  --microsegment "10.240.12.0/24:443,5432" \
  --credential-ttl 60s \
  --constitution prod-itil-guardrails
```

### 5. Monitor Execution & Emergency Controls

```bash
# Stream live plan-vs-execution diffs and quarantine verdicts
surya swarm watch --agent incident-responder --plan-diff

# Trigger an immediate 60-second state rollback for a specific change
surya rollback --change-id CHG-90412

# Engage the sub-100ms multi-layer kill switch across all active agents
surya halt --all --reason "emergency-freeze"
```

---

## Request Execution Lifecycle

Every autonomous workflow in SURYA passes through six deterministic gates:

1. **Telemetry Quarantine:** Incoming alerts, logs, and ticket payloads are stripped of active instructions by an isolated quarantine model before entering agent context.
2. **Plan Synthesis & Cache Check:** The planner agent queries the 3-tier state-aware cache and emits a structured execution DAG.
3. **Constitution & Scope Verification:** The policy gateway intersects human and agent cryptographic scopes and validates the DAG against the signed `Constitution`.
4. **Ephemeral Sandbox Provisioning:** SURYA spins up a task-scoped `IP:Port` micro-segment and mints 60-second JIT credentials scoped strictly to the approved target.
5. **Audited Execution & Diffing:** Tool calls execute inside the sandbox while streaming live plan-vs-execution telemetry to immutable audit logs.
6. **Health Verification or Rollback:** Post-change health checks validate SLO stability; any anomaly triggers an automated rollback within 60 seconds.

---

## Contributing

Contributions are welcome! Please read [CONTRIBUTING.md](CONTRIBUTING.md) and our [Code of Conduct](CODE_OF_CONDUCT.md) before submitting pull requests. All security vulnerabilities should be reported privately via [SECURITY.md](SECURITY.md).

## License

SURYA is licensed under the [Apache License 2.0](LICENSE). See [NOTICE](NOTICE) for attribution details.
