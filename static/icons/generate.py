#!/usr/bin/env python3
"""Builds the shipped icons from the designs in generated/.

generated/personal-media-{light,dark,maskable}.svg are the design sources
(1024 units). This writes icon.svg and favicon.svg (light tile, dark variant
under prefers-color-scheme) and rasterises the PNGs with rsvg-convert
(`brew install librsvg`). Run: python3 static/icons/generate.py
"""
import re
import subprocess
from pathlib import Path

HERE = Path(__file__).resolve().parent
SRC = HERE / "generated"


def read(name):
    return (SRC / f"personal-media-{name}.svg").read_text()


def themed_svg():
    """One SVG: the light design, recoloured by CSS when the viewer prefers dark."""
    light = read("light")
    # The keyhole is drawn in the tile colour in both designs, so it follows .tile.
    svg = light
    svg = svg.replace('<g transform="">', "<g>")
    svg = re.sub(r'<rect ([^>]*)fill="#1d4ed8"', r'<rect \1class="tile"', svg)
    svg = svg.replace('fill="#fafaf9"', 'class="sheet"')
    svg = svg.replace('fill="#dbeafe"', 'class="fold"')
    svg = svg.replace('fill="#1d4ed8"', 'class="tile"')
    css = "    .tile { fill: #1d4ed8; } .sheet { fill: #fafaf9; } .fold { fill: #dbeafe; }\n"
    css += "    @media (prefers-color-scheme: dark) {\n"
    css += "      .tile { fill: #1c1917; } .sheet { fill: #93c5fd; } .fold { fill: #60a5fa; }\n"
    css += "    }\n"
    dark = read("dark")
    assert all(c in dark for c in ("#1c1917", "#93c5fd", "#60a5fa")), "dark design changed"
    return svg.replace(">", f">\n  <style>\n{css}  </style>", 1)


def full_bleed(svg):
    """Square corners: the OS applies its own mask (apple-touch, maskable)."""
    return re.sub(r'\srx="\d+"', "", svg, count=1)


def png(svg_text, size, name):
    subprocess.run(
        ["rsvg-convert", "-w", str(size), "-h", str(size), "-o", str(HERE / name)],
        input=svg_text.encode(),
        check=True,
    )


themed = themed_svg()
(HERE / "icon.svg").write_text(themed)
(HERE / "favicon.svg").write_text(themed)
light = read("light")
png(light, 512, "icon-512.png")
png(light, 192, "icon-192.png")
png(full_bleed(read("maskable")), 512, "icon-maskable-512.png")
png(full_bleed(light), 180, "apple-touch-icon.png")
png(light, 32, "favicon-32.png")
png(light, 16, "favicon-16.png")
