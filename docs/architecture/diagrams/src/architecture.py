"""Architecture diagram: planes, gateways, supervision, records, infrastructure. Usage: python3 architecture.py OUT.svg"""
import sys
from svglib import *

W = 1800
s = SVG(W, 1600, "SURYA architecture",
        "SURYA sits between AI agents and the models, MCP tools and peer agents they use. "
        "Every request passes identity and policy, goes through a governed gateway, is supervised "
        "by the sentinel, governor and kill switch, and is recorded in a hash-chained audit ledger.")

LX, LW = 50, 250
CX, CW = 340, 1120
RX, RW = 1500, 250
IX, IW = CX + 20, CW - 40


def row(y, items, color, n, gap, size=13.8, tsize=18, minh=0):
    """Draw a row of n cards inside the runtime frame; return its bottom."""
    w = (IW - 40 - (n - 1) * gap) / n
    h = max([s.card_h(w, t, b, size, tag, tsize) for (t, tag, b) in items] + [minh])
    for i, (t, tag, b) in enumerate(items):
        s.card(IX + 20 + i * (w + gap), y, w, h, t, b, color, size=size, tag=tag, title_size=tsize)
    return y + h, w


def compact_row(y, items, color, n, gap, arrows=False):
    w = (IW - 40 - (n - 1) * gap) / n
    lines = [wrap(b, 13.4, w - 32) for _, b in items]
    h = 40 + 17 * max(len(l) for l in lines) + 6
    for i, ((t, b), ls) in enumerate(zip(items, lines)):
        x = IX + 20 + i * (w + gap)
        s.add(f'<rect x="{x}" y="{y}" width="{w}" height="{h}" rx="12" fill="{CARD}" stroke="{color}" stroke-opacity=".55" stroke-width="1.4"/>')
        s.add(f'<rect x="{x}" y="{y+10}" width="4" height="{h-20}" rx="2" fill="{color}"/>')
        s.text(x + 18, y + 25, t, 16.5, INK, 700)
        for j, l in enumerate(ls):
            s.text(x + 18, y + 45 + j * 17, l, 13.4, MUTE)
        if arrows and i < n - 1:
            s.arrow([(x + w + 6, y + h / 2), (x + w + gap - 6, y + h / 2)], color)
    return y + h


s.background()
s.header("ARCHITECTURE", "How SURYA governs", "every agent action",
         "Secure Unified Runtime for Your Agents: one self-hosted layer between your agents and everything they touch.")

FT = 200
s.out.append(None)  # placeholder: frame and bands are drawn under the cards
y = FT + 54
bands = []

b = y
y = compact_row(y + 40, [
    ("Sign-in (OIDC)", "Your identity provider. Issuer checked (RFC 9207), weak token algorithms refused."),
    ("Request context", "Every call carries tenant, environment, user, roles and trust level. No context, no access."),
    ("Policy (OPA)", "Role and attribute rules as tested code. Per-environment profile: default or strict."),
], GOLD, 3, 46, arrows=True) + 14
bands.append((b, y, "1 · Every request: who is it, and are they allowed?", GOLD))
y += 18

b = y
y, cw = row(y + 40, [
    ("LLM gateway", "surya-gw", ["One API for local and cloud models. Signed system prompts checked on every load, budgets, cost- and trust-aware routing, failover.",
                                 "Cache partitioned by tenant, env, role, commit and policy; writes never cached."]),
    ("MCP gateway", "surya-agentgw /mcp", ["A tool's risk (read, write, destructive) comes from the signed registry, never from the tool itself.",
                                           "Arguments checked against the signed schema. Writes wait for a human. Credentials leased per call."]),
    ("A2A gateway", "surya-agentgw", ["Agent-to-agent protocol v1.0 with a signed agent card. Callers only see their own tasks.",
                                      "Outbound delegation uses token exchange; depth and cycles are checked."]),
], SUN, 3, 24)
y += 14
bands.append((b, y, "2 · Data plane: the only doors to models, tools and other agents", SUN))
dp_top, dp_bot = b, y
y += 18

b = y
y, _ = row(y + 40, [
    ("Orchestrator", "Temporal workflow", ["Each run: plan, check, call tools, read results safely, draft, then verify its own answer (chain-of-verification).",
                                         "Survives crashes; tool calls are never retried blindly."]),
    ("Quarantine reader", "dual-LLM", ["Tool output is read only by a model with no tools. It must return small, schema-checked JSON facts.",
                                      "The planner never sees raw tool text."]),
    ("Human approval", "HITL", ["Write and destructive calls pause until a reviewer approves the exact arguments (SHA-256).",
                                "Single use. Nobody approves their own request; prod needs MFA."]),
    ("Releases and environments", "GitHub to prod", ["Environments you define (dev, test, prod...). Signed bundle per commit, eval and red-team gate, promote the same digest, one-call rollback."]),
], ORANGE, 4, 18, size=13.4, tsize=17)
y += 14
bands.append((b, y, "3 · Control plane: durable runs, human approval, releases", ORANGE))
y += 18

b = y
y, _ = row(y + 40, [
    ("Sentinel", "intent, whole conversation", ["Scores the full flow for injection, exfiltration, goal drift and escalation, against each agent's learned baseline.",
                                                 "Score 0.5: every later call needs a human. 0.8: run quarantined and halted."]),
    ("Governor", "runaway behaviour", ["Sliding windows across all replicas: tool loops, run floods, trigger storms, deep or circular delegation, cost spikes.",
                                       "Throttles or suspends. Limits are platform config only."]),
    ("Kill switch", "< 100 ms", ["Halt one run or everything. Signed halt state over NATS reaches every gateway; streams cancel mid-call.",
                                 "Leases revoked, runs cancelled. Works with the database down."]),
], EMBER, 3, 24, size=13.6)
y += 14
bands.append((b, y, "4 · Supervision: watch every run, stop any run", EMBER))
y += 18

b = y
y = compact_row(y + 40, [
    ("Signed registries", "Tools and system prompts, signed (Ed25519 or hybrid with ML-DSA-65). Drift is detected."),
    ("Audit ledger", "SHA-256 hash chain, append only. Written before the action: no record, no action."),
    ("Secret leases", "60 to 300 s credentials per task and tool. No static passwords. Revoked on halt."),
    ("Decision traces", "Every step's reasoning as OpenTelemetry GenAI spans. PII redacted first."),
], OK, 4, 18) + 14
bands.append((b, y, "5 · Records you can trust", OK))
y += 18

s.add(f'<rect x="{IX}" y="{y}" width="{IW}" height="32" rx="16" fill="{SKY}" fill-opacity=".08" stroke="{SKY}" stroke-opacity=".45"/>')
s.text(IX + IW / 2, y + 21.5, "Tenant + environment on everything: database rows (row-level security), cache keys, credentials, halt keys, NATS subjects",
       14, SKY, 600, anchor="middle")
FB = y + 32 + 20

keep, s.out = s.out, []
s.add(f'<rect x="{CX}" y="{FT}" width="{CW}" height="{FB-FT}" rx="24" fill="#0E1320" stroke="{SUN}" stroke-opacity=".55" stroke-width="2"/>')
s.add(f'<use href="#sun" x="{CX+22}" y="{FT+14}" width="26" height="26"/>')
s.text(CX + 58, FT + 34, "SURYA RUNTIME", 17, SUN, 800, spacing=3)
s.text(CX + 262, FT + 34, "two Go services: surya-gw (models) and surya-agentgw (tools, agents, runs, console)", 15, DIM, 500)
for (a, bb, lab, col) in bands:
    s.band(IX, a, IW, bb - a, lab, col)
under, s.out = s.out, keep
i = s.out.index(None)
s.out[i:i + 1] = under

# ---------- left: who acts
s.text(LX, FT + 34, "WHO ACTS", 14, DIM, 800, spacing=2.5)
left = [
    ("Apps and people", "start a run", ["Ask an agent for a goal over A2A (message:send). It runs as a durable workflow."]),
    ("Your own agents", "any framework", ["Call the model API and MCP tools through SURYA instead of directly."]),
    ("Operators and reviewers", "SURYA console", ["Watch live runs, approve or reject calls, halt a run or everything."]),
    ("GitHub", "releases", ["Webhooks and Actions OIDC bring each commit in as a signed bundle."]),
    ("Peer agents", "inbound A2A", ["Other organisations' agents, under the same policy and audit."]),
]
hs = [s.card_h(LW, t, bd, 13.8, tag, 17.5) for t, tag, bd in left]
ly = FT + 54
lrail = CX - 22
lm = []
for (t, tag, bd), h in zip(left, hs):
    s.card(LX, ly, LW, h, t, bd, GOLD, size=13.8, tag=tag, title_size=17.5)
    lm.append(ly + h / 2)
    s.arrow([(LX + LW, ly + h / 2), (lrail, ly + h / 2)], GOLD, head=False, width=2.5)
    ly += h + 20
entry = (bands[0][0] + bands[0][1]) / 2
s.arrow([(lrail, max(lm)), (lrail, min(lm + [entry]))], GOLD, head=False, width=2.5)
s.arrow([(lrail, entry), (IX - 6, entry)], GOLD, width=2.5)
s.add(f'<text x="{LX}" y="{ly + 14}" font-family="{FONT}" font-size="14" fill="{GOLD}" font-weight="600">Every request enters through</text>')
s.add(f'<text x="{LX}" y="{ly + 33}" font-family="{FONT}" font-size="14" fill="{GOLD}" font-weight="600">sign-in and policy (1) first.</text>')

principles = [
    ("Fails closed", "principle", ["Policy, audit or credentials unavailable: the action is refused. Sentinel down: writes need a human. Halt heartbeat silent for 1\u00a0s: everything stops."]),
    ("Untrusted stays data", "principle", ["User text, tool output, peer replies and model output never enter the instruction channel."]),
]
py = ly + 62
for (t, tag, bd) in principles:
    h = s.card_h(LW, t, bd, 13.4, tag, 17)
    s.card(LX, py, LW, h, t, bd, EMBER if t == "Fails closed" else SKY, size=13.4, tag=tag, title_size=17)
    py += h + 16

# ---------- right: what they touch
s.text(RX, FT + 34, "WHAT THEY TOUCH", 14, DIM, 800, spacing=2.5)
right = [
    ("Models", "local or cloud", ["vLLM, Ollama, llama.cpp, LM Studio, any OpenAI-compatible API, Anthropic."]),
    ("MCP tool servers", "your systems", ["Each tool registered and signed. Optional per-task gVisor/Kata sandbox, deleted on halt."]),
    ("Peer agents", "outbound A2A", ["Delegation with exchanged, audience-bound tokens."]),
]
hs = [s.card_h(RW, t, bd, 13.8, tag, 17.5) for t, tag, bd in right]
ry = dp_top + 40
rail = CX + CW + 20
mids = []
for (t, tag, bd), h in zip(right, hs):
    s.card(RX, ry, RW, h, t, bd, SUN, size=13.8, tag=tag, title_size=17.5)
    mids.append(ry + h / 2)
    ry += h + 22
src = (dp_top + dp_bot) / 2
s.arrow([(IX + IW, src), (rail, src)], SUN, head=False, width=2.5)
s.arrow([(rail, min(mids)), (rail, max(mids))], SUN, head=False, width=2.5)
for m in mids:
    s.arrow([(rail, m), (RX - 6, m)], SUN, width=2.5)
s.text(RX, dp_top + 26, "TLS 1.3 + HYBRID ML-KEM", 12.5, SUN, 800, spacing=1.5)

# ---------- infrastructure
y = FB + 34
s.text(LX, y + 4, "RUNS ON (ALL OPEN SOURCE, PERMISSIVE LICENCES)", 14, DIM, 800, spacing=2.5)
infra = [
    ("PostgreSQL 18", "Row-level security per tenant, pgvector semantic cache, hash-chained audit, approvals, leases."),
    ("NATS JetStream", "Signed halt state and heartbeats; the telemetry the governor watches. No database in the halt path."),
    ("Temporal", "Durable agent runs and eval runs; pauses for approvals; cancelled by the kill switch."),
    ("Your identity provider", "Any OIDC provider (Keycloak, Entra ID, Okta...). MFA required for prod changes."),
    ("OpenTelemetry collector", "Optional. Decision traces as GenAI spans to Jaeger, Grafana or your SIEM."),
]
iw = (W - 2 * LX - 4 * 18) / 5
lines = [wrap(bd, 13.4, iw - 32) for _, bd in infra]
ih = 44 + 17 * max(len(l) for l in lines) + 6
for i, ((t, bd), ls) in enumerate(zip(infra, lines)):
    x = LX + i * (iw + 18)
    s.add(f'<rect x="{x}" y="{y+18}" width="{iw}" height="{ih}" rx="12" fill="{CARD}" stroke="{SKY}" stroke-opacity=".45" stroke-width="1.4"/>')
    s.add(f'<rect x="{x}" y="{y+30}" width="4" height="{ih-24}" rx="2" fill="{SKY}"/>')
    s.text(x + 18, y + 45, t, 16.5, INK, 700)
    for j, l in enumerate(ls):
        s.text(x + 18, y + 66 + j * 17, l, 13.4, MUTE)

# ---------- deploy + PQC strips
y = y + 18 + ih + 22
hw = (W - 2 * LX - 18) / 2
strips = [
    ("DEPLOY ANYWHERE", "Docker Compose for one node · Helm for any Kubernetes (restricted pods, default-deny network) · air-gap bundle with a verifier", GOLD),
    ("POST-QUANTUM READY", "TLS 1.3 + hybrid ML-KEM (X25519MLKEM768) on every link, PostgreSQL included · hybrid Ed25519 + ML-DSA-65 signatures", OK),
]
sl = [wrap(t, 14.5, hw - 44) for _, t, _ in strips]
sh = 40 + 19 * max(len(l) for l in sl) + 6
for i, ((lab, txt, col), ls) in enumerate(zip(strips, sl)):
    x = LX + i * (hw + 18)
    s.add(f'<rect x="{x}" y="{y}" width="{hw}" height="{sh}" rx="14" fill="{col}" fill-opacity=".07" stroke="{col}" stroke-opacity=".45"/>')
    s.text(x + 20, y + 27, lab, 13.5, col, 800, spacing=2.2)
    for j, l in enumerate(ls):
        s.text(x + 20, y + 50 + j * 19, l, 14.5, INK, 500)

s.resize(int(y + sh + 70))
s.footer("github.com/NagaRameshKB/surya · Apache-2.0", "Drawn from the code on main, December 2026")
s.save(sys.argv[1])
