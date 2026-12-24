"""Render the real offline CLI transcript as a static screenshot and a progressive GIF."""
from html import escape
from pathlib import Path
import subprocess
import sys
import tempfile

root = Path(__file__).resolve().parents[1]
output = subprocess.check_output([sys.executable, "gh_audit.py", "demo"], cwd=root, text=True)
lines = ["$ gh-audit-mcp demo", *output.splitlines()]
with tempfile.TemporaryDirectory() as work:
    args = ["convert", "-loop", "0"]
    for end, delay in [(2, 110), (7, 150), (8, 200), (len(lines), 420)]:
        svg = ['<svg xmlns="http://www.w3.org/2000/svg" width="1152" height="586">',
               '<rect width="100%" height="100%" rx="22" fill="#0d1b2b"/>',
               '<path d="M0 67H1152" stroke="#30455b"/>',
               '<text x="576" y="41" text-anchor="middle" fill="#a5bdd1" font-family="DejaVu Sans Mono" font-size="18">gh-audit   /   release review</text>']
        for index,color in enumerate(["#fc9284","#fdcd74","#5ee1b3"]):
            svg.append(f'<circle cx="{37+27*index}" cy="34" r="8" fill="{color}"/>')
        for index,line in enumerate(lines[:end]):
            color = ("#69efbe" if line.startswith("$") else "#ff9d8e" if line.startswith(("-", "TAMPERED")) else
                     "#ffda88" if line.startswith("HIGH") else "#8ecbff" if line.startswith("0") else "#d2dfec")
            svg.append(f'<text x="38" y="{111+index*36}" fill="{color}" font-family="DejaVu Sans Mono" font-size="24">{escape(line)}</text>')
        png = Path(work)/f"{end}.png"
        subprocess.run(["rsvg-convert","-o",png],input=("".join(svg)+"</svg>").encode(),check=True)
        args.extend(["-delay",str(delay),png])
    (root/"docs/demo.png").write_bytes(png.read_bytes())
    subprocess.run([*args,"-layers","Optimize",root/"docs/demo.gif"],check=True)
