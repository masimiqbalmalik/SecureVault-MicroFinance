"""Render captured command output as a terminal-style PNG (for the report and slides)."""
import re
import textwrap
from pathlib import Path

from PIL import Image, ImageDraw, ImageFont

FONT = "C:/Windows/Fonts/consola.ttf"
FONT_B = "C:/Windows/Fonts/consolab.ttf"
ANSI = re.compile(r"\x1b\[[0-9;]*m")
COLORS = {"bg": (24, 26, 33), "bar": (42, 45, 56), "fg": (214, 219, 228), "prompt": (110, 200, 150),
          "red": (255, 110, 100), "yellow": (240, 200, 90), "green": (120, 220, 140), "cyan": (110, 200, 230),
          "dim": (140, 148, 160)}


def _color(line: str):
    u = line.upper()
    if any(k in u for k in ("CRITICAL", "[FAIL]", "TAMPERING DETECTED", "CRACKED", "CLEARTEXT", "INVALID",
                            "CAPTURED PASSWORD", "[!]", "FAILED", "BROKEN")):
        return COLORS["red"]
    if any(k in u for k in ("REJECTED", "BLOCKED", "PREVENTED", "ALERT", "WARN", "DRY RUN", "LOCKED")):
        return COLORS["yellow"]
    if any(k in u for k in ("[OK]", "PASSED", " PASS", "TRUE", "VERIFIED", "DONE.", "[ok]", "<- CHOSEN")):
        return COLORS["green"]
    if line.startswith(("===", "---", " PART", "Summary", "RESULT")) or re.match(r"^\s?\d\.\s[A-Z]", line):
        return COLORS["cyan"]
    return COLORS["fg"]


def render(command: str, output: str, out_png: Path, title: str = "Windows PowerShell", width_chars: int = 118,
           max_lines: int = 70) -> Path:
    font = ImageFont.truetype(FONT, 15)
    bold = ImageFont.truetype(FONT_B, 15)
    lines = []
    for raw in ANSI.sub("", output).replace("\r", "").splitlines():
        if raw.startswith("WARNING: No libpcap") or "Wireshark is installed" in raw:
            continue
        lines.extend(textwrap.wrap(raw, width_chars, subsequent_indent="    ") or [""])
    if len(lines) > max_lines:
        lines = lines[:max_lines - 1] + [f"... ({len(lines) - max_lines + 1} more lines)"]
    cw, lh = 8.3, 20
    w = int(width_chars * cw) + 40
    h = 44 + 30 + lh * (len(lines) + 1) + 20
    img = Image.new("RGB", (w, h), COLORS["bg"])
    d = ImageDraw.Draw(img)
    d.rectangle([0, 0, w, 34], fill=COLORS["bar"])
    for i, c in enumerate([(255, 95, 86), (255, 189, 46), (39, 201, 63)]):
        d.ellipse([14 + i * 22, 11, 26 + i * 22, 23], fill=c)
    d.text((90, 9), title, font=font, fill=COLORS["dim"])
    y = 48
    d.text((20, y), "PS D:\\Projects\\SecureVault> ", font=bold, fill=COLORS["prompt"])
    d.text((20 + int(29 * cw), y), command, font=bold, fill=(255, 255, 255))
    y += lh + 8
    for line in lines:
        d.text((20, y), line, font=font, fill=_color(line))
        y += lh
    out_png.parent.mkdir(parents=True, exist_ok=True)
    img.save(out_png)
    return out_png
