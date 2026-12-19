"""Forged-email detector: score a raw email (.eml) for spoofing/phishing signs.

    python phishing/header_check.py phishing/sample_exercise_email.eml
    (Outlook: File > Save As .msg -> or Gmail: Show original > Download original)

Adverse condition: a forged email. Checks SPF/DKIM/DMARC results, From vs
Return-Path / Reply-To mismatch, look-alike domains, urgency wording and link
targets that differ from their visible text.
"""
import email
import re
import sys
from email import policy
from pathlib import Path

TRUSTED = "securevault.lab"
URGENT = ["expires today", "suspended", "immediately", "action required", "verify your", "within 24 hours"]


def lookalike(domain: str) -> bool:
    d = domain.lower()
    norm = d.replace("1", "l").replace("0", "o").replace("rn", "m").replace("-lab.com", ".lab")
    return d != TRUSTED and (norm == TRUSTED or TRUSTED.split(".")[0] in norm)


def domain_of(addr: str) -> str:
    m = re.search(r"@([\w.-]+)", addr or "")
    return m.group(1).lower() if m else ""


msg = email.message_from_bytes(Path(sys.argv[1]).read_bytes(), policy=policy.default)
findings, score = [], 0
frm, rpath, reply = msg.get("From", ""), msg.get("Return-Path", ""), msg.get("Reply-To", "")
auth = (msg.get("Authentication-Results") or "").lower()

print(f"From:        {frm}\nReturn-Path: {rpath}\nReply-To:    {reply}\nSubject:     {msg.get('Subject')}\n")
for mech in ("spf", "dkim", "dmarc"):
    m = re.search(mech + r"=(\w+)", auth)
    res = m.group(1) if m else "none"
    if res != "pass":
        findings.append(f"{mech.upper()} = {res}  (sender not authenticated)")
        score += 3 if mech == "dmarc" else 2
if domain_of(frm) and domain_of(rpath) and domain_of(frm) != domain_of(rpath):
    findings.append(f"From domain {domain_of(frm)} != Return-Path domain {domain_of(rpath)}")
    score += 2
if reply and domain_of(reply) != domain_of(frm):
    findings.append(f"Reply-To goes to a different domain: {domain_of(reply)}")
    score += 2
if lookalike(domain_of(frm)):
    findings.append(f"Look-alike of our domain: {domain_of(frm)} vs {TRUSTED}")
    score += 4
body = msg.get_body(preferencelist=("html", "plain"))
text = body.get_content() if body else ""
for href, label in re.findall(r'href="([^"]+)"[^>]*>(.*?)</a>', text, flags=re.S | re.I):
    host = re.sub(r"^https?://([^/:]+).*", r"\1", href)
    if TRUSTED not in host:
        findings.append(f"Link '{re.sub('<[^>]+>', '', label).strip()}' points to {host}, not {TRUSTED}")
        score += 3
hits = [w for w in URGENT if w in (text + str(msg.get("Subject"))).lower()]
if hits:
    findings.append(f"Pressure wording: {', '.join(hits)}")
    score += 1
if re.search(r"password|authenticator code|otp", text, re.I):
    findings.append("Asks for password/codes (IT never does this by email)")
    score += 2

for f in findings:
    print(f"  [!] {f}")
verdict = "PHISHING - quarantine and report" if score >= 6 else "SUSPICIOUS - verify by phone" if score >= 3 else "No strong indicators"
print(f"\nRisk score {score}  ->  {verdict}")
