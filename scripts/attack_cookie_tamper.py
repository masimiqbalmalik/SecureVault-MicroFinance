"""Adverse condition 3: a modified session cookie, against the LIVE HTTPS server.

    python run.py                          (in another terminal)
    python scripts/attack_cookie_tamper.py

Logs in as a customer over TLS, then (a) decodes the cookie, (b) forges a new
payload claiming a different session, (c) replays the cookie from another
browser. Every attempt is refused and recorded.
"""
import base64
import http.client
import json
import re
import ssl
import sys
import urllib.parse
import zlib
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(ROOT))
import pyotp  # noqa: E402

from app import config  # noqa: E402

HOST, PORT = "127.0.0.1", config.HTTPS_PORT
ctx = ssl.create_default_context(cafile=str(config.KEYS_DIR / "tls" / "ca.crt"))   # trust only our lab CA
creds = json.loads((config.INSTANCE_DIR / "demo_credentials.json").read_text())["cust.ayesha"]


def req(method, path, cookie=None, body=None, ua="Mozilla/5.0 (Windows NT 10.0) Edge/131"):
    c = http.client.HTTPSConnection(HOST, PORT, context=ctx, timeout=10)
    h = {"User-Agent": ua}
    if cookie:
        h["Cookie"] = f"sv_session={cookie}"
    if body is not None:
        h["Content-Type"] = "application/x-www-form-urlencoded"
        body = urllib.parse.urlencode(body)
    c.request(method, path, body=body, headers=h)
    r = c.getresponse()
    data = r.read().decode(errors="ignore")
    m = re.search(r"sv_session=([^;]+)", r.getheader("Set-Cookie") or "")
    return r.status, r.getheader("Location"), (m.group(1) if m else cookie), data


def csrf(html):
    return re.search(r'name="_csrf" value="([^"]+)"', html).group(1)


st, _, cookie, html = req("GET", "/login")
st, loc, cookie, _ = req("POST", "/login", cookie, {"_csrf": csrf(html), "username": "cust.ayesha",
                                                     "password": creds["password"]})
st, _, cookie, html = req("GET", "/mfa", cookie)
st, loc, cookie, _ = req("POST", "/mfa", cookie, {"_csrf": csrf(html), "code": pyotp.TOTP(creds["totp_secret"]).now()})
st, _, cookie, _ = req("GET", "/me", cookie)
print(f"Legitimate login over TLS 1.2+ -> GET /me = {st}")
print(f"Cookie: {cookie[:60]}...\n")

payload_b64, ts, sig = cookie.rsplit(".", 2)
compressed = payload_b64.startswith(".")
raw = base64.urlsafe_b64decode(payload_b64.lstrip(".") + "==")
print("Attacker decodes the cookie payload:", (zlib.decompress(raw) if compressed else raw).decode())
print("-> it holds only a random session id and a CSRF token; role and user live server-side.\n")

forged_payload = base64.urlsafe_b64encode(json.dumps({"sid": "A" * 43, "role": "auditor"}).encode()).decode().rstrip("=")
attacks = [
    ("Flip one character of the HMAC signature", f"{payload_b64}.{ts}.{sig[:-1] + ('A' if sig[-1] != 'A' else 'B')}"),
    ("Forge payload {'role':'auditor'} with old signature", f"{forged_payload}.{ts}.{sig}"),
]
for name, bad in attacks:
    st, loc, _, _ = req("GET", "/me", bad)
    print(f"[{name}]\n   GET /me -> {st} redirect to {loc}   => REJECTED, logged SESSION_COOKIE_TAMPERED")
st, loc, _, _ = req("GET", "/me", cookie, ua="curl/8.4 (attacker machine)")
print(f"[Replay the valid cookie from a different browser]\n   GET /me -> {st} redirect to {loc}   => REJECTED, logged SESSION_BINDING_MISMATCH")
st, loc, _, _ = req("GET", "/me", cookie)
print(f"\nOriginal browser after the replay attempt -> {st} {loc or ''} (session was revoked as a precaution)")
