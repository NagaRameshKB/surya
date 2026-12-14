"""Rebuild the SURYA diagrams: python3 docs/architecture/diagrams/src/build.py

Writes architecture.svg, components.svg and request-flow.svg next to this folder. With --png
it also renders PNGs (1800 px wide) through Playwright Chromium (needs node + playwright).
The Python here is the source: change it and rebuild, never edit the generated SVGs by hand.
"""
import pathlib
import subprocess
import sys

HERE = pathlib.Path(__file__).resolve().parent
OUT = HERE.parent
DIAGRAMS = {"architecture.py": "architecture", "components.py": "components", "request_flow.py": "request-flow"}

for script, name in DIAGRAMS.items():
    subprocess.run([sys.executable, str(HERE / script), str(OUT / f"{name}.svg")], cwd=HERE, check=True)
    print("wrote", OUT / f"{name}.svg")
    if "--png" in sys.argv:
        subprocess.run(["node", str(HERE / "render.js"), str(OUT / f"{name}.svg"), str(OUT / f"{name}.png"), "1"], check=True)
        print("wrote", OUT / f"{name}.png")
