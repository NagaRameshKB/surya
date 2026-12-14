"""Tiny SVG helpers for the SURYA diagrams (dark saffron-and-gold, carousel style)."""
from xml.sax.saxutils import escape

FONT = "Inter, 'Segoe UI', Helvetica, Arial, sans-serif"
MONO = "'JetBrains Mono', 'DejaVu Sans Mono', Menlo, Consolas, monospace"
BG, CARD, LINE = "#0A0D14", "#141A27", "#263045"
INK, MUTE, DIM = "#F6F1E7", "#A9B1C0", "#6E7891"
GOLD, SUN, ORANGE, EMBER, OK, SKY = "#FFD87A", "#FFB020", "#FF8A3D", "#FF5A3C", "#3DD6A0", "#8FB3FF"

# rough Inter advance widths (em) for wrapping
def text_w(s, size, bold=False):
    w = 0.0
    for ch in s:
        if ch in "il.,:;'|!·": w += 0.28
        elif ch in "fjrt()[]{}/-": w += 0.36
        elif ch == " ": w += 0.27
        elif ch in "mwMW@": w += 0.86
        elif ch.isupper() or ch.isdigit(): w += 0.66
        else: w += 0.54
    return w * size * (1.1 if bold else 1.04)

def wrap(s, size, width, bold=False):
    lines, cur = [], ""
    for word in s.split(" "):
        t = (cur + " " + word).strip()
        if cur and text_w(t, size, bold) > width:
            lines.append(cur); cur = word
        else:
            cur = t
    if cur: lines.append(cur)
    return lines

class SVG:
    def __init__(self, w, h, title, desc):
        self.w, self.h, self.out = w, h, []
        self.head = f'''<svg xmlns="http://www.w3.org/2000/svg" viewBox="0 0 {w} {h}" width="{w}" height="{h}" role="img" aria-labelledby="t d">
<title id="t">{escape(title)}</title>
<desc id="d">{escape(desc)}</desc>
<defs>
  <radialGradient id="glowA" cx="100%" cy="0%" r="70%"><stop offset="0" stop-color="#FF8C1E" stop-opacity=".16"/><stop offset="1" stop-color="#FF8C1E" stop-opacity="0"/></radialGradient>
  <radialGradient id="glowB" cx="0%" cy="100%" r="60%"><stop offset="0" stop-color="#FF5A28" stop-opacity=".08"/><stop offset="1" stop-color="#FF5A28" stop-opacity="0"/></radialGradient>
  <radialGradient id="core" cx="50%" cy="50%" r="50%"><stop offset="0" stop-color="#FFF3C4"/><stop offset=".45" stop-color="#FFC23D"/><stop offset="1" stop-color="#FF6A1A"/></radialGradient>
  <linearGradient id="hl" x1="0" y1="0" x2="1" y2="0"><stop offset="0" stop-color="{GOLD}"/><stop offset=".45" stop-color="{SUN}"/><stop offset="1" stop-color="#FF7A1A"/></linearGradient>
  <symbol id="sun" viewBox="0 0 48 48"><g stroke="{SUN}" stroke-width="3" stroke-linecap="round"><line x1="24" y1="3" x2="24" y2="9"/><line x1="24" y1="39" x2="24" y2="45"/><line x1="3" y1="24" x2="9" y2="24"/><line x1="39" y1="24" x2="45" y2="24"/><line x1="9.2" y1="9.2" x2="13.4" y2="13.4"/><line x1="34.6" y1="34.6" x2="38.8" y2="38.8"/><line x1="9.2" y1="38.8" x2="13.4" y2="34.6"/><line x1="34.6" y1="13.4" x2="38.8" y2="9.2"/></g><circle cx="24" cy="24" r="9" fill="url(#core)"/></symbol>
'''
        self.markers = {}

    def marker(self, color):
        mid = "m" + color.strip("#")
        if mid not in self.markers:
            self.markers[mid] = f'<marker id="{mid}" viewBox="0 0 10 10" refX="8.5" refY="5" markerWidth="7" markerHeight="7" orient="auto-start-reverse"><path d="M0,0 L10,5 L0,10 z" fill="{color}"/></marker>'
        return mid

    def add(self, s): self.out.append(s)

    def background(self):
        self.add(f'<rect width="{self.w}" height="{self.h}" fill="{BG}"/>')
        self.add(f'<rect width="{self.w}" height="{self.h}" fill="url(#glowA)"/>')
        self.add(f'<rect width="{self.w}" height="{self.h}" fill="url(#glowB)"/>')

    def header(self, kicker, title, accent, sub, x=60):
        self.add(f'<use href="#sun" x="{x}" y="38" width="34" height="34"/>')
        self.add(f'<text x="{x+46}" y="64" font-family="{FONT}" font-weight="800" font-size="24" letter-spacing="7" fill="{SUN}">SURYA</text>')
        self.add(f'<text x="{x+190}" y="63" font-family="{FONT}" font-weight="600" font-size="17" letter-spacing="2.5" fill="{DIM}">{escape(kicker)}</text>')
        self.add(f'<text x="{x}" y="128" font-family="{FONT}" font-weight="800" font-size="46" letter-spacing="-1" fill="{INK}">{escape(title)} <tspan fill="url(#hl)">{escape(accent)}</tspan></text>')
        self.add(f'<text x="{x}" y="166" font-family="{FONT}" font-size="20" fill="{MUTE}">{escape(sub)}</text>')

    def resize(self, h):
        old = f'viewBox="0 0 {self.w} {self.h}" width="{self.w}" height="{self.h}"'
        self.head = self.head.replace(old, f'viewBox="0 0 {self.w} {h}" width="{self.w}" height="{h}"')
        self.out[:3] = [s.replace(f'height="{self.h}"', f'height="{h}"') for s in self.out[:3]]
        self.h = h

    def footer(self, left, right):
        y = self.h - 28
        self.add(f'<text x="60" y="{y}" font-family="{FONT}" font-size="16" fill="{DIM}">{escape(left)}</text>')
        self.add(f'<text x="{self.w-60}" y="{y}" text-anchor="end" font-family="{FONT}" font-size="16" fill="{DIM}">{escape(right)}</text>')

    def text(self, x, y, s, size=16, color=INK, weight=400, anchor="start", mono=False, spacing=0, italic=False):
        fam = MONO if mono else FONT
        extra = f' letter-spacing="{spacing}"' if spacing else ""
        extra += ' font-style="italic"' if italic else ""
        self.add(f'<text x="{x}" y="{y}" text-anchor="{anchor}" font-family="{fam}" font-size="{size}" font-weight="{weight}" fill="{color}"{extra}>{escape(s)}</text>')

    def lines(self, x, y, lines, size=15, color=MUTE, lh=None, weight=400, anchor="start", mono=False):
        lh = lh or size * 1.38
        for i, l in enumerate(lines):
            self.text(x, y + i * lh, l, size, color, weight, anchor, mono)
        return y + len(lines) * lh

    def band(self, x, y, w, h, label, color, note=None):
        self.add(f'<rect x="{x}" y="{y}" width="{w}" height="{h}" rx="18" fill="{color}" fill-opacity=".045" stroke="{color}" stroke-opacity=".38" stroke-width="1.5"/>')
        self.text(x + 20, y + 27, label.upper(), 13.5, color, 800, spacing=2.2)
        if note:
            self.text(x + w - 20, y + 27, note, 14, DIM, 500, anchor="end")

    def card_h(self, w, title, body, size=15, tag=None, title_size=19, mono_lines=None):
        ty = 48 if tag else 32
        ty += len(wrap(title, title_size, w - 36, True)) * title_size * 1.25 + 4
        for para in ([body] if isinstance(body, str) else body):
            ty += len(wrap(para, size, w - 36)) * size * 1.38 + 4
        if mono_lines:
            ty += 2 + 18 * len(mono_lines)
        return ty - size + 10

    def card(self, x, y, w, h, title, body, color, size=15, tag=None, title_size=19, mono_lines=None):
        self.add(f'<rect x="{x}" y="{y}" width="{w}" height="{h}" rx="12" fill="{CARD}" stroke="{color}" stroke-opacity=".55" stroke-width="1.4"/>')
        self.add(f'<rect x="{x}" y="{y+12}" width="4" height="{h-24}" rx="2" fill="{color}"/>')
        tx = x + 20
        ty = y + 32
        if tag:
            self.text(tx, y + 24, tag.upper(), 11.5, color, 800, spacing=1.6)
            ty = y + 48
        for tl in wrap(title, title_size, w - 36, True):
            self.text(tx, ty, tl, title_size, INK, 700)
            ty += title_size * 1.25
        ty += 4
        if isinstance(body, str):
            body = [body]
        for para in body:
            ls = wrap(para, size, w - 36)
            ty = self.lines(tx, ty, ls, size) + 4
        if mono_lines:
            ty += 2
            for m in mono_lines:
                self.text(tx, ty, m, 13, color, 500, mono=True)
                ty += 18
        return ty

    def pill(self, x, y, s, color, size=14, h=28, fill=True):
        w = text_w(s, size, True) + 26
        self.add(f'<rect x="{x}" y="{y}" width="{w:.0f}" height="{h}" rx="{h/2}" fill="{color}" fill-opacity="{.12 if fill else 0}" stroke="{color}" stroke-opacity=".55"/>')
        self.text(x + 13, y + h / 2 + size * .36, s, size, color, 700)
        return x + w

    def arrow(self, pts, color, dashed=False, width=2, label=None, lx=None, ly=None, lanchor="middle", lcolor=None, head=True, both=False):
        d = "M" + " L".join(f"{a},{b}" for a, b in pts)
        m = self.marker(color)
        dash = ' stroke-dasharray="7 6"' if dashed else ""
        ends = f' marker-end="url(#{m})"' if head else ""
        if both: ends += f' marker-start="url(#{m})"'
        self.add(f'<path d="{d}" fill="none" stroke="{color}" stroke-width="{width}" stroke-linejoin="round"{dash}{ends}/>')
        if label:
            if lx is None:
                (x1, y1), (x2, y2) = pts[0], pts[-1]
                lx, ly = (x1 + x2) / 2, (y1 + y2) / 2 - 8
            self.text(lx, ly, label, 13, lcolor or color, 600, anchor=lanchor)

    def badge(self, cx, cy, n, color=SUN, r=15):
        self.add(f'<circle cx="{cx}" cy="{cy}" r="{r}" fill="{color}"/>')
        self.text(cx, cy + 5.5, str(n), 15, "#1A0E00", 800, anchor="middle")

    def save(self, path):
        defs = self.head + "\n".join(self.markers.values()) + "\n</defs>\n"
        with open(path, "w") as f:
            f.write(defs + "\n".join(self.out) + "\n</svg>\n")
