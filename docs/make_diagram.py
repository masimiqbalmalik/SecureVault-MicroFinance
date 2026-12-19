"""Draw docs/architecture.png (used in the design note and slides)."""
from pathlib import Path

from PIL import Image, ImageDraw, ImageFont

W, H = 1600, 860
img = Image.new("RGB", (W, H), "white")
d = ImageDraw.Draw(img)
F = lambda s, b=False: ImageFont.truetype("C:/Windows/Fonts/segoeuib.ttf" if b else "C:/Windows/Fonts/segoeui.ttf", s)  # noqa: E731
INK, MUTED, BRAND, LINE = (29, 36, 48), (94, 104, 118), (36, 87, 197), (205, 213, 224)
RED, AMBER = (180, 35, 24), (181, 71, 8)


def box(x, y, w, h, title, lines, fill=(245, 247, 250), edge=LINE, tcol=INK):
    d.rounded_rectangle([x, y, x + w, y + h], 14, fill=fill, outline=edge, width=2)
    d.text((x + 16, y + 12), title, font=F(22, True), fill=tcol)
    for i, ln in enumerate(lines):
        d.text((x + 16, y + 48 + i * 27), ln, font=F(17), fill=MUTED)


def arrow(x1, y1, x2, y2, label="", col=BRAND, lx=None, ly=None):
    d.line([x1, y1, x2, y2], fill=col, width=4)
    import math
    a = math.atan2(y2 - y1, x2 - x1)
    for s in (2.6, -2.6):
        d.line([x2, y2, x2 - 16 * math.cos(a + s / 6), y2 - 16 * math.sin(a + s / 6)], fill=col, width=4)
    if label:
        d.text((lx or (x1 + x2) / 2 - 90, ly or (y1 + y2) / 2 - 30), label, font=F(16, True), fill=col)


d.text((40, 24), "SecureVault Micro-Finance: lab architecture and security controls", font=F(30, True), fill=INK)
d.text((40, 66), "3 machines on an isolated lab subnet 192.168.56.0/24", font=F(18), fill=MUTED)

box(40, 120, 380, 230, "WS1: loan officer / auditor",
    ["Edge browser, lab CA trusted", "Firewall: inbound deny, SMB out blocked", "Static ARP entry for server",
     "Defender + ASR rules, screen lock", "TOTP authenticator on phone"])
box(40, 400, 380, 230, "WS2: Kali (red-team tests)",
    ["arpspoof / Wireshark (own lab only)", "phishing landing server :8081", "consented exercise only",
     "ArpGuard runs on WS1 and server"], fill=(255, 250, 235), edge=(254, 223, 137), tcol=AMBER)
box(40, 680, 380, 140, "Customers (phones)",
    ["Same HTTPS app, customer role", "own record only, MFA at first login"])

arrow(420, 235, 640, 300, "HTTPS 8443, TLS 1.2+", lx=440, ly=222)
arrow(420, 750, 640, 520, "HTTPS 8443", lx=500, ly=660)
arrow(420, 515, 640, 420, "ARP spoof / sniff", col=RED, lx=440, ly=500)

d.rounded_rectangle([640, 120, 1560, 820], 18, fill=(244, 247, 253), outline=BRAND, width=3)
d.text((660, 132), "Server 192.168.56.10  (firewall: only 8443 from lab subnet; HTTP/SMB/RDP blocked)", font=F(20, True), fill=BRAND)
box(670, 180, 420, 300, "Flask app (run.py)",
    ["1  HMAC-SHA256 signed cookie (tamper alert)", "2  server-side session: idle 30m / abs 8h",
     "3  CSRF token on every POST", "4  RBAC + ownership checks", "5  Argon2id + TOTP, lockout, rate limit",
     "6  step-up TOTP above PKR 250k", "7  CSP / HSTS / no-store headers", "8  Ed25519 signs every decision"],
    fill="white")
box(1110, 180, 420, 190, "Key ring  keys/  (ACL: service only)",
    ["master.key 256-bit  -> HKDF-SHA256", "KEK wraps AES-256 DEK (envelope)", "audit / session / blind-index keys",
     "officers' Ed25519 keys, AES-GCM wrapped"], fill="white")
box(1110, 390, 420, 150, "TLS  keys/tls/",
    ["lab root CA (ECDSA P-256)", "server cert: securevault.lab + IP", "TLS 1.2 min, AEAD ciphers only"], fill="white")
box(670, 510, 420, 290, "SQLite  instance/securevault.db",
    ["customers: name, CNIC, phone, income,", "  history = AES-256-GCM, AAD=row+column",
     "CNIC blind index (HMAC) for search", "users: Argon2id hash, TOTP seed encrypted",
     "loans: decision + Ed25519 signature", "audit_log: HMAC hash chain, append-only", "  triggers block UPDATE/DELETE"],
    fill="white")
box(1110, 560, 420, 240, "Detection & ops",
    ["verify_integrity.py (nightly, exit 2 = alert)", "ArpGuard: R1 protected-IP spoof = CRITICAL",
     "  R2 flapping, R3 unsolicited flood", "firewall drop log, Windows audit policy",
     "/admin: locked accounts, chain status"], fill="white")
arrow(880, 480, 880, 510, col=INK)
arrow(1090, 300, 1110, 280, col=INK)

out = Path(__file__).with_name("architecture.png")
img.save(out)
print("saved", out)
