"""Component diagram: the three binaries, their internal packages, shared libraries and external systems. Usage: python3 components.py OUT.svg"""
import sys
from svglib import *

W = 1800
s = SVG(W, 1500, "SURYA components",
        "The three SURYA binaries (surya-gw, surya-agentgw, surya CLI), the internal Go packages inside "
        "each, the shared libraries, and the external systems they use.")
s.background()
s.header("COMPONENTS", "What runs, and", "how it fits together",
         "Three Go binaries built from the internal/ packages. Every arrow is a call path in the code on main.")

LX, LW = 50, 240
CX, CR = 330, 1450
RX, RW = 1490, 260
CW = CR - CX


def proc(x, y, w, h, name, path, note, color=SUN):
    s.add(f'<rect x="{x}" y="{y}" width="{w}" height="{h}" rx="20" fill="#0E1320" stroke="{color}" stroke-opacity=".7" stroke-width="2"/>')
    s.add(f'<rect x="{x}" y="{y}" width="{w}" height="46" rx="20" fill="{color}" fill-opacity=".10"/>')
    s.add(f'<rect x="{x}" y="{y+26}" width="{w}" height="20" fill="#0E1320"/>')
    s.text(x + 22, y + 31, name, 21, color, 800, mono=True)
    s.text(x + 22 + text_w(name, 21) * 1.08 + 16, y + 30, path, 14, DIM, 500, mono=True)
    s.text(x + w - 22, y + 30, note, 14.5, MUTE, 500, anchor="end")


def chip(x, y, w, h, pkg, txt, color, size=13):
    s.add(f'<rect x="{x}" y="{y}" width="{w}" height="{h}" rx="10" fill="{CARD}" stroke="{color}" stroke-opacity=".55" stroke-width="1.3"/>')
    pk = pkg if isinstance(pkg, list) else [pkg]
    for j, l in enumerate(pk):
        s.text(x + 12, y + 21 + j * 16, l, 12.5, color, 600, mono=True)
    for j, l in enumerate(wrap(txt, size, w - 22)):
        s.text(x + 12, y + 40 + (len(pk) - 1) * 16 + j * 16.5, l, size, MUTE)


# ================= surya-gw
GY, GH = 200, 196
proc(CX, GY, CW, GH, "surya-gw", "cmd/surya-gw", "LLM gateway · POST /v1/chat/completions (OpenAI-compatible)")
steps = [
    (["llmgw/httpapi"], "OpenAI-style request; OIDC token checked by authn"),
    (["authz", "killswitch"], "Allowed in this env? Halted? Bind the call to its run"),
    (["registry/prompts"], "Signed system prompt; any mismatch aborts"),
    (["llmgw/cache"], "Exact, then semantic (pgvector), per partition key"),
    (["governor", "budget · router"], "Admit, reserve spend, pick a model"),
    (["audit"], "Append llm.invoke to the hash chain first"),
    (["llmgw failover"], "Circuit breakers; fail over before the first token"),
]
n = len(steps)
cw = (CW - 44 - (n - 1) * 18) / n
for i, (p, t) in enumerate(steps):
    x = CX + 22 + i * (cw + 18)
    chip(x, GY + 62, cw, 116, p, t, SUN, size=12.8)
    if i < n - 1:
        s.arrow([(x + cw + 2, GY + 120), (x + cw + 16, GY + 120)], SUN, width=1.8)

# ================= surya-agentgw
AY = GY + GH + 26
AH = 640
proc(CX, AY, CW, AH, "surya-agentgw", "cmd/surya-agentgw", "MCP · A2A · approvals · kill switch · releases · console · Temporal worker", ORANGE)

# column A: routes
ax, aw = CX + 22, 330
s.text(ax, AY + 76, "HTTP ROUTES → PACKAGE", 12.5, ORANGE, 800, spacing=1.8)
routes = [
    ("POST /mcp/{server}", "mcpgw", "MCP 2026-07-28 tool calls, fully governed"),
    ("POST /message:send · /tasks/*", "a2agw", "A2A v1.0; signed agent card; starts an AgentRun"),
    ("/v1/approvals/*", "orchestrator/hitl", "Approval inbox; a decision signals the run"),
    ("/v1/halts/*", "killswitch", "Halt a run or all; two-person lift"),
    ("/v1/environments/*", "envmgr", "Org-defined environments and profiles"),
    ("/v1/github/* · /v1/releases/*", "release · release/eval", "Signed bundles, eval gate, promotion"),
    ("GET /console/ (+ live SSE)", "console · web/dist", "Read-only views, RLS + OPA on every query"),
]
ry = AY + 90
route_y = {}
for (r, p, t) in routes:
    h = 70
    s.add(f'<rect x="{ax}" y="{ry}" width="{aw}" height="{h}" rx="10" fill="{CARD}" stroke="{ORANGE}" stroke-opacity=".45" stroke-width="1.2"/>')
    s.text(ax + 12, ry + 20, r, 12.5, INK, 600, mono=True)
    s.text(ax + 12, ry + 39, p, 12.5, ORANGE, 600, mono=True)
    for j, l in enumerate(wrap(t, 12.6, aw - 24)[:1]):
        s.text(ax + 12, ry + 58, l, 12.6, MUTE)
    route_y[p] = (ry, h)
    ry += h + 8

# column B: Temporal worker
bx, bw = ax + aw + 30, 400
s.text(bx, AY + 76, "TEMPORAL WORKER (when temporal is configured)", 12.5, ORANGE, 800, spacing=1.8)
s.add(f'<rect x="{bx}" y="{AY+90}" width="{bw}" height="{AH-110}" rx="14" fill="{ORANGE}" fill-opacity=".04" stroke="{ORANGE}" stroke-opacity=".4" stroke-dasharray="5 5"/>')
s.text(bx + 16, AY + 116, "orchestrator.AgentRun", 15, INK, 700, mono=True)
s.text(bx + 16, AY + 136, "durable workflow, one per run", 13, DIM)
acts = [
    ("Plan", "model plans with the verified prompt; plan checked against allowed tools"),
    ("Guard", "sentinel + sentinel/baseline score the whole flow; ≥0.5 forces approval, ≥0.8 quarantines"),
    ("CallTool", "mcpgw.LocalClient: the same gateway path, in process"),
    ("Quarantine", "orchestrator/quarantine: tool-less model, bounded JSON facts"),
    ("Draft → Questions → Answer → Revise", "chain-of-verification before the answer"),
]
ay = AY + 152
act_y = {}
for (a, t) in acts:
    ls = wrap(t, 12.8, bw - 50)
    h = 26 + 16.5 * len(ls) + 8
    s.add(f'<rect x="{bx+16}" y="{ay}" width="{bw-32}" height="{h}" rx="9" fill="{CARD}" stroke="{ORANGE}" stroke-opacity=".5"/>')
    s.text(bx + 30, ay + 20, a, 13, ORANGE, 700, mono=True)
    for j, l in enumerate(ls):
        s.text(bx + 30, ay + 38 + j * 16.5, l, 12.8, MUTE)
    act_y[a] = (ay, h)
    ay += h + 8
s.add(f'<rect x="{bx+16}" y="{ay+4}" width="{bw-32}" height="58" rx="9" fill="{CARD}" stroke="{SUN}" stroke-opacity=".55"/>')
s.text(bx + 30, ay + 24, "embedded llmgw", 13, SUN, 700, mono=True)
s.text(bx + 30, ay + 44, "every model call takes the surya-gw pipeline above", 12.8, MUTE)
ay += 72
s.add(f'<rect x="{bx+16}" y="{ay}" width="{bw-32}" height="58" rx="9" fill="{CARD}" stroke="{ORANGE}" stroke-opacity=".5"/>')
s.text(bx + 30, ay + 20, "release/eval.EvalRun", 13, ORANGE, 700, mono=True)
s.text(bx + 30, ay + 40, "dry runs + red-team corpus gate a promotion", 12.8, MUTE)

# column C: background loops
cx_, cw_ = bx + bw + 30, CR - 22 - (bx + bw + 30)
s.text(cx_, AY + 76, "BACKGROUND", 12.5, ORANGE, 800, spacing=1.8)
bg = [
    ("killswitch.Controller", "Signs halts (Ed25519, or hybrid with ML-DSA-65) into NATS KV; signed heartbeat every 200 ms", EMBER),
    ("killswitch.Enforcer", "On a halt: cancel the Temporal run, revoke its leases, delete its sandbox pods", EMBER),
    ("governor.Bus", "Shared telemetry windows; a suspension becomes a run halt", EMBER),
    ("sandbox reaper", "Deletes gVisor/Kata pods past their deadline", EMBER),
    ("telemetry", "Decision traces, PII redacted, OTLP GenAI export", OK),
]
by = AY + 90
for (p, t, col) in bg:
    ls = wrap(t, 12.8, cw_ - 24)
    h = 28 + 16.5 * len(ls) + 6
    chip(cx_, by, cw_, h, p, t, col, size=12.8)
    by += h + 8

# internal arrows (worker <-> routes)
my = route_y["mcpgw"][0]
cty = act_y["CallTool"][0] + 20
s.arrow([(bx + 16, cty), (bx - 8, cty), (bx - 8, my + 52), (ax + aw + 4, my + 52)], ORANGE, width=1.8)
a2 = route_y["a2agw"][0] + 35
s.arrow([(ax + aw + 2, a2), (bx - 17, a2), (bx - 17, AY + 112), (bx + 10, AY + 112)], GOLD, width=1.8)
hy = route_y["orchestrator/hitl"][0] + 35
s.arrow([(ax + aw + 2, hy), (bx - 25, hy), (bx - 25, AY + 128), (bx + 10, AY + 128)], GOLD, width=1.8, dashed=True)

# ================= shared libraries
SY = AY + AH + 26
libs = [
    ("tenancy", "request context; RLS scope via WithTx"),
    ("authn", "OIDC, RFC 9207, allowed algorithms"),
    ("authz", "OPA with embedded Rego, env profiles"),
    ("audit", "SHA-256 hash-chained ledger"),
    ("secrets", "60–300 s leases, token exchange"),
    ("registry/*", "signed tools and prompts; signing"),
    ("killswitch/plane", "halt Switch + governor Bus"),
    ("tlspolicy · httpx", "TLS 1.3 + ML-KEM; hardened HTTP"),
]
s.add(f'<rect x="{CX}" y="{SY}" width="{CW}" height="150" rx="20" fill="{OK}" fill-opacity=".04" stroke="{OK}" stroke-opacity=".5" stroke-width="1.6"/>')
s.text(CX + 22, SY + 30, "SHARED LIBRARIES · linked into every binary", 13.5, OK, 800, spacing=1.8)
lw = (CW - 44 - 3 * 14) / 4
for i, (p, t) in enumerate(libs):
    x = CX + 22 + (i % 4) * (lw + 14)
    y = SY + 44 + (i // 4) * 50
    s.add(f'<rect x="{x}" y="{y}" width="{lw}" height="42" rx="9" fill="{CARD}" stroke="{OK}" stroke-opacity=".45"/>')
    s.text(x + 12, y + 18, p, 12.5, OK, 700, mono=True)
    s.text(x + 12, y + 34, t, 12.3, MUTE)

# ================= CLI
CY = SY + 176
proc(CX, CY, CW, 96, "surya", "cmd/surya", "operator CLI (admin DSN, never the app role)", GOLD)
cmds = ["db migrate", "db create-tenant", "keys generate", "tls check", "release bundle"]
x = CX + 22
for c in cmds:
    x = s.pill(x, CY + 54, c, GOLD, 13.5, 28) + 12

# ================= left callers
s.text(LX, GY + 20, "CALLERS", 14, DIM, 800, spacing=2.5)
callers = [
    ("Agent apps and SDKs", ["OpenAI-compatible model calls and MCP tool calls"], GY + 40, [(GY + 120, CX), ("mcpgw", None)]),
    ("Run requesters and peer agents", ["A2A: start a run, read or cancel your task"], None, [("a2agw", None)]),
    ("Operators and reviewers", ["Browser: console, approvals, halts"], None, [("orchestrator/hitl", None), ("killswitch", None), ("console · web/dist", None)]),
    ("GitHub", ["HMAC webhooks; Actions OIDC uploads"], None, [("release · release/eval", None)]),
    ("Platform admin", ["Migrations, tenants, keys, TLS proof"], CY + 6, [(CY + 48, CX)]),
]
prev_bottom = 0
for (t, b, y, targets) in callers:
    if y is None:
        p = targets[0][0]
        y = max(route_y[p][0] - 8, prev_bottom + 16)
    h = s.card_h(LW, t, b, 13.2, None, 16)
    s.card(LX, y, LW, h, t, b, GOLD, size=13.2, title_size=16)
    for k, (tg, _) in enumerate(targets):
        if isinstance(tg, str):
            ty = route_y[tg][0] + 35
        else:
            ty = tg
        sy = y + h / 2 + (k - (len(targets) - 1) / 2) * 10
        tx = ax if isinstance(tg, str) else CX
        if abs(sy - ty) < 2:
            s.arrow([(LX + LW + 2, sy), (tx - 6, ty)], GOLD, width=1.8)
        else:
            mxx = LX + LW + 18 + k * 8
            s.arrow([(LX + LW + 2, sy), (mxx, sy), (mxx, ty), (tx - 6, ty)], GOLD, width=1.8)
    prev_bottom = y + h

# ================= right: external systems
s.text(RX, GY + 20, "EXTERNAL SYSTEMS", 14, DIM, 800, spacing=2.5)
ext = [
    ("PostgreSQL 18", "gw · agentgw · cli", "Row-level security on every tenant table: audit_records, hitl_approvals, secret_leases, tool and prompt registries, agent_runs, trace_events, llm_cache (pgvector), agent_baselines…", SKY),
    ("NATS JetStream", "gw · agentgw", "KV surya_halt_runs, _global, _lifts; surya.halt.heartbeat; surya.telemetry.<tenant>.<env>", SKY),
    ("Temporal", "agentgw", "Task queue for AgentRun and EvalRun; signals carry approvals", SKY),
    ("OIDC identity provider", "gw · agentgw", "Discovery and JWKS; PKCE login for the console", SKY),
    ("Model servers", "gw · agentgw worker", "vLLM, Ollama, llama.cpp, LM Studio, OpenAI-compatible, Anthropic", SUN),
    ("MCP tool servers · peer agents", "agentgw", "Upstream tools/call with a leased bearer; outbound A2A via token exchange", SUN),
    ("Kubernetes API", "agentgw (optional)", "Delete sandbox pods and network policies", SUN),
    ("OTLP collector", "agentgw (optional)", "OpenTelemetry GenAI spans", OK),
]
ey = GY + 56
for (t, used, d, col) in ext:
    ls = wrap(d, 12.6, RW - 34)
    h = 48 + 16 * len(ls) + 10
    s.add(f'<rect x="{RX}" y="{ey}" width="{RW}" height="{h}" rx="12" fill="{CARD}" stroke="{col}" stroke-opacity=".5" stroke-width="1.3"/>')
    s.add(f'<rect x="{RX}" y="{ey+10}" width="4" height="{h-20}" rx="2" fill="{col}"/>')
    s.text(RX + 16, ey + 22, t, 15, INK, 700)
    s.text(RX + 16, ey + 40, "← " + used, 12, col, 600, mono=True)
    for j, l in enumerate(ls):
        s.text(RX + 16, ey + 60 + j * 16, l, 12.6, MUTE)
    ey += h + 12
# one bus from the binaries to the externals
rail = CR + 20
s.arrow([(CR, GY + 120), (rail, GY + 120)], SKY, head=False, width=2)
s.arrow([(CR, AY + AH / 2), (rail, AY + AH / 2)], SKY, head=False, width=2)
s.arrow([(CR, CY + 48), (rail, CY + 48)], SKY, head=False, width=2)
s.arrow([(rail, GY + 80), (rail, CY + 48)], SKY, head=False, width=2)
s.arrow([(rail, GY + 80), (RX - 6, GY + 80)], SKY, width=2)
s.text(RX, GY + 42, "every link: TLS 1.3 + hybrid ML-KEM", 12.5, SKY, 600)

end = max(CY + 96, ey) + 70
s.resize(int(end))
s.footer("github.com/NagaRameshKB/surya · Apache-2.0", "Drawn from the code on main, December 2026")
s.save(sys.argv[1])
