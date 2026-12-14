"""Request flow: one destructive MCP tool call through SURYA, as a sequence diagram. Usage: python3 request_flow.py OUT.svg"""
import sys
from svglib import *

W = 1800
s = SVG(W, 1800, "SURYA request flow: an agent makes an irreversible MCP call",
        "Sequence of one destructive MCP tool call through SURYA: registry and policy checks, a durable pause "
        "for human approval of the exact arguments, audit before action, a short-lived credential, the upstream "
        "call, and the quarantined reading of the result.")
s.background()
s.header("REQUEST FLOW", "One irreversible tool call,", "step by step",
         "An agent run wants to call crm/delete_customer, a tool the signed registry marks destructive. This is the path in the code.")

PX = 50          # phase column
LX0, LX1 = 190, 1750
n = 6
lw = (LX1 - LX0) / n
cx = [LX0 + lw * (i + .5) for i in range(n)]
lanes = [
    ("Agent run", "orchestrator.AgentRun", "Temporal workflow", ORANGE),
    ("MCP gateway", "mcpgw", "POST /mcp/{server}", SUN),
    ("Checks", "registry · killswitch", "governor · authz (OPA)", GOLD),
    ("Human approval", "orchestrator/hitl", "Approval inbox + reviewer", ORANGE),
    ("Audit and secrets", "audit · secrets", "hash chain · leases", OK),
    ("MCP tool server", "crm (your system)", "upstream", SKY),
]
HY = 196
for i, (t, p, sub, col) in enumerate(lanes):
    x = LX0 + i * lw + 8
    s.add(f'<rect x="{x}" y="{HY}" width="{lw-16}" height="84" rx="14" fill="{CARD}" stroke="{col}" stroke-opacity=".65" stroke-width="1.5"/>')
    s.add(f'<rect x="{x}" y="{HY}" width="{lw-16}" height="5" rx="2" fill="{col}"/>')
    s.text(cx[i], HY + 32, t, 18, INK, 700, anchor="middle")
    s.text(cx[i], HY + 53, p, 12.5, col, 600, anchor="middle", mono=True)
    s.text(cx[i], HY + 71, sub, 12.5, DIM, 500, anchor="middle")

# rows: (kind, a, b, text, color)  kind: 'msg' a->b, 'ret' dashed a->b, 'self' note on lane a
rows = [
    ("self", 0, 0, "Plan made with the signed prompt. Sentinel scores the whole run so far: under 0.5, carry on.", ORANGE),
    ("msg", 0, 1, "tools/call crm/delete_customer {id: 4711}, on behalf of the person who started the run", ORANGE),
    ("msg", 1, 2, "Risk from the signed manifest: destructive, needs approval. Args checked against the signed schema, then hashed (SHA-256).", SUN),
    ("ret", 2, 1, "Kill switch: not halted · Governor: no loop or flood · OPA: this role may write in this environment", GOLD),
    ("msg", 1, 3, "No approval yet: open one for this tool, args hash, requester and run", SUN),
    ("ret", 1, 0, "\"Approval required\" + approval id. Nothing has touched the CRM.", SUN),
    ("self", 0, 0, "The run pauses durably: no worker held, survives restarts, times out if nobody answers.", ORANGE),
    ("self", 3, 3, "A reviewer sees the exact arguments. Nobody approves their own request; prod needs MFA.", ORANGE),
    ("ret", 3, 0, "Approved: signal the run", ORANGE),
    ("msg", 0, 1, "Same call again, now carrying the approval id", ORANGE),
    ("msg", 1, 3, "Consume: approved, same tool, same args hash, same requester, not expired. Single use, audited.", SUN),
    ("msg", 1, 4, "Append tool.call to the hash chain. If the append fails, stop: no record, no action.", SUN),
    ("msg", 1, 4, "Lease a credential for 60 s, scoped to this run, tool and server", SUN),
    ("msg", 1, 5, "Forward over TLS 1.3 + ML-KEM, bound to the run: a halt cuts the call off mid-flight", SUN),
    ("ret", 5, 1, "Result", SKY),
    ("msg", 1, 4, "Revoke the lease · append tool.result with the result's SHA-256", SUN),
    ("ret", 1, 0, "Result, labelled trust = tool_output (data, never instructions)", SUN),
    ("self", 0, 0, "Sentinel scores again. The quarantine reader turns the output into small JSON facts; only those reach the drafter.", ORANGE),
]
phases = [(0, 3, "CHECK", GOLD), (4, 8, "PAUSE FOR A HUMAN", ORANGE), (9, 15, "ACT", SUN), (16, 17, "READ SAFELY", OK)]

y = HY + 116
row_y = []
for k, (kind, a, b, txt, col) in enumerate(rows):
    if kind == "self":
        w = lw * 1.0 - 24
        ls = wrap(txt, 13.6, w - 30)
        h = 18 * len(ls) + 18
    else:
        w = abs(cx[b] - cx[a]) - 40
        ls = wrap(txt, 13.6, max(w, 340) - 10)
        h = 18 * len(ls) + 22
    row_y.append((y, h, ls, w))
    y += h + 14
END = y

# phase bands + lifelines underneath
for (i0, i1, lab, col) in phases:
    top = row_y[i0][0] - 8
    bot = row_y[i1][0] + row_y[i1][1] + 6
    s.add(f'<rect x="{PX}" y="{top}" width="{LX1-PX}" height="{bot-top}" rx="14" fill="{col}" fill-opacity=".035" stroke="{col}" stroke-opacity=".22"/>')
    lines_ = wrap(lab, 13, 110, True)
    mid = (top + bot) / 2 - (len(lines_) - 1) * 9
    for j, l in enumerate(lines_):
        s.text(PX + 16, mid + 5 + j * 18, l, 13, col, 800, spacing=1.6)
for i, (_, _, _, col) in enumerate(lanes):
    s.add(f'<line x1="{cx[i]}" y1="{HY+86}" x2="{cx[i]}" y2="{END}" stroke="{col}" stroke-opacity=".35" stroke-width="1.5" stroke-dasharray="3 6"/>')

for k, ((kind, a, b, txt, col), (ry, h, ls, w)) in enumerate(zip(rows, row_y)):
    num = k + 1
    if kind == "self":
        x = cx[a] - lw / 2 + 12
        s.add(f'<rect x="{x}" y="{ry}" width="{lw-24}" height="{h}" rx="10" fill="{CARD}" stroke="{col}" stroke-opacity=".6" stroke-width="1.3"/>')
        s.lines(x + 26, ry + 22, ls, 13.6, INK)
        s.badge(x, ry + h / 2, num, col, 13)
        continue
    ay = ry + h - 6
    x1, x2 = cx[a], cx[b]
    d = 1 if x2 > x1 else -1
    s.arrow([(x1 + d * 6, ay), (x2 - d * 8, ay)], col, dashed=(kind == "ret"), width=2.2)
    mid = (x1 + x2) / 2
    for j, l in enumerate(ls):
        s.text(mid, ry + 14 + j * 18, l, 13.6, INK if kind == "msg" else MUTE, 500, anchor="middle")
    s.badge(x1 + d * 16, ay, num, col, 12)

# bottom panels
y = END + 20
panels = [
    ("KILL SWITCH, AT ANY STEP", "A run halt reaches every gateway in under 100 ms. The upstream call is cancelled, the lease revoked, the workflow cancelled and any sandbox pods deleted.", EMBER),
    ("FAILS CLOSED", "Registry, policy, approval store, audit or credential broker unavailable: the call is refused. Change one byte of the arguments and the approval no longer matches.", GOLD),
    ("WHAT THE AGENT NEVER GETS", "A standing credential, raw tool output in its instructions, or a way to approve its own action. The tool's own description cannot lower its risk.", OK),
]
pw = (W - 2 * PX - 2 * 18) / 3
pls = [wrap(t, 14.2, pw - 40) for _, t, _ in panels]
ph = 46 + 19.5 * max(len(l) for l in pls) + 8
for i, ((lab, txt, col), ls) in enumerate(zip(panels, pls)):
    x = PX + i * (pw + 18)
    s.add(f'<rect x="{x}" y="{y}" width="{pw}" height="{ph}" rx="14" fill="{col}" fill-opacity=".07" stroke="{col}" stroke-opacity=".5"/>')
    s.text(x + 20, y + 28, lab, 13.5, col, 800, spacing=2)
    for j, l in enumerate(ls):
        s.text(x + 20, y + 52 + j * 19.5, l, 14.2, INK, 500)

s.resize(int(y + ph + 70))
s.footer("github.com/NagaRameshKB/surya · internal/mcpgw/call.go · internal/orchestrator/workflow.go", "Drawn from the code on main, December 2026")
s.save(sys.argv[1])
