"""Build every written deliverable from the real results of this repository.

    python docs/build_docs.py

Reads results/benchmark.json, results/02_tests.txt, results/*.txt, results/phishing_results.json
(if the exercise has been run) and screenshots/*.png, and writes to docs/:
    SecureVault_Design_Note.docx
    SecureVault_Threat_Mitigation_Table.docx
    SecureVault_Phishing_Exercise_Report.docx
    SecureVault_Consent_Form.docx
    SecureVault_Presentation.pptx
"""
import json
import re
from pathlib import Path

from docx import Document
from docx.enum.table import WD_TABLE_ALIGNMENT
from docx.enum.text import WD_ALIGN_PARAGRAPH
from docx.oxml import OxmlElement
from docx.oxml.ns import qn
from docx.shared import Cm, Pt, RGBColor
from pptx import Presentation
from pptx.dml.color import RGBColor as PRGB
from pptx.enum.shapes import MSO_SHAPE
from pptx.enum.text import PP_ALIGN
from pptx.util import Emu, Inches
from pptx.util import Pt as PPt

ROOT = Path(__file__).resolve().parent.parent
DOCS, RES, SS = ROOT / "docs", ROOT / "results", ROOT / "screenshots"
REPO_URL = "https://github.com/masimiqbalmalik/SecureVault-MicroFinance"
BRAND, INK, MUTED = RGBColor(0x24, 0x57, 0xC5), RGBColor(0x14, 0x21, 0x3D), RGBColor(0x5C, 0x6B, 0x80)

# ------------------------------------------------------------------ real numbers
bench = json.loads((RES / "benchmark.json").read_text())["results"]


def b(prefix, key="ms"):
    for k, v in bench.items():
        if k.startswith(prefix):
            return v[key] if isinstance(v, dict) else v
    raise KeyError(prefix)


ARGON_MS = b("Argon2id m=19MiB")
ARGON_64 = b("Argon2id m=64MiB")
MD5_RATE = b("MD5", "ops_per_sec")
ARGON_RATE = b("Argon2id m=19MiB", "ops_per_sec")
AES_FIELD_US = b("AES-256-GCM encrypt one field") * 1000
AES_MBPS = bench["aes_gcm_throughput_MBps"]
ED_SIGN, RSA_SIGN = b("Ed25519 sign"), b("RSA-3072 PSS sign")
ED_GEN, RSA_GEN = b("Ed25519 key generation"), b("RSA-3072 key generation")
tests_txt = (RES / "02_tests.txt").read_text(encoding="utf-8")
TESTS_PASSED = int(re.search(r"(\d+) passed", tests_txt).group(1))
TEAM_FILE = DOCS / "team.json"   # fill in once; every document and the title slide use it
_team = json.loads(TEAM_FILE.read_text(encoding="utf-8")) if TEAM_FILE.exists() else {"members": []}
_members = [m for m in _team["members"] if m.get("name") or m.get("reg_no")]
TEAM = " · ".join(f"{m.get('name') or '__________'} ({m.get('reg_no') or '______'})" for m in _members) or \
    "Team member 1 (Reg. No. ______) · Team member 2 (Reg. No. ______) · Team member 3 (Reg. No. ______)"
TEAM_SHORT = " · ".join(m.get("name") or m["reg_no"] for m in _members) or \
    "Team member 1 · Team member 2 · Team member 3"

THREATS = [
    ("T1  Staff credential theft via phishing → loan-officer account takeover",
     "High: phishing is the most common entry point; a small team and a fast-approval culture make urgent pretexts work.",
     "High: attacker can approve fraudulent loans and read PII of all 500 customers.",
     "HIGH",
     "Mandatory TOTP for every account (stolen password alone fails: demonstrated); lockout after 5 failed password/TOTP "
     "attempts; per-IP rate limit; step-up TOTP for loans > PKR 250k; every decision Ed25519-signed so it is attributable; "
     "phishing-awareness exercise + header checker; outbound SMB blocked on workstations.",
     "Real-time phishing proxy (AitM) relaying a live TOTP code. Next iteration: FIDO2/WebAuthn security keys for officers."),
    ("T2  Insider or stolen-backup access to the database (read or silently edit records)",
     "Medium: IT staff and officers have legitimate server/app access; backups get copied.",
     "High: PII disclosure; altered loan amounts/decisions; erased traces.",
     "HIGH",
     "AES-256-GCM field encryption with keys outside the DB (a copied DB file is ciphertext); AAD stops row swapping; "
     "IT role has no PII permission; triggers block edits to decided loans and the audit log; Ed25519 signatures + HMAC "
     "hash chain + GCM tags detect any change (demonstrated: 3/3 tampering types caught); nightly verify_integrity.py.",
     "Someone holding BOTH the DB and master.key (server administrator) can read data; tail truncation of the audit log. "
     "Next: master key in TPM/DPAPI or HSM, daily export of the audit head hash to the regulator."),
    ("T3  Network interception on the office LAN (sniffing, ARP-spoofing man-in-the-middle)",
     "Medium: flat 3-machine LAN, shared office, free tools (arpspoof, Wireshark).",
     "High: captured credentials or session cookies; altered traffic.",
     "MEDIUM-HIGH",
     "HTTPS only (TLS 1.2+, ECDHE + AES-GCM/ChaCha20, forward secrecy), HSTS, Secure/HttpOnly/SameSite cookies bound "
     "to the browser; lab CA trusted on clients; firewall default-deny with only 8443 from the lab subnet; static ARP "
     "entry for the server; ArpGuard flags a spoofed server/gateway on the first packet (demonstrated).",
     "A user who installs a rogue root CA; Wi-Fi outside the lab. Next: 802.1X/port security on the switch, DAI."),
]


# ------------------------------------------------------------------ docx helpers
def new_doc(margin_cm=1.8, size=10):
    doc = Document()
    for s in doc.sections:
        s.left_margin = s.right_margin = Cm(margin_cm)
        s.top_margin = s.bottom_margin = Cm(1.6)
    st = doc.styles["Normal"]
    st.font.name, st.font.size = "Calibri", Pt(size)
    st.element.rPr.rFonts.set(qn("w:eastAsia"), "Calibri")
    st.paragraph_format.space_after = Pt(3)
    for lvl, sz in ((1, 13), (2, 11)):
        h = doc.styles[f"Heading {lvl}"]
        h.font.name, h.font.size, h.font.color.rgb = "Calibri", Pt(sz), BRAND if lvl == 1 else INK
        h.element.rPr.rFonts.set(qn("w:asciiTheme"), "")
        h.paragraph_format.space_before, h.paragraph_format.space_after = Pt(8 if lvl == 1 else 5), Pt(2)
    return doc


def para(doc, text, bold_lead=None, size=None, italic=False, color=None, align=None):
    p = doc.add_paragraph()
    if bold_lead:
        r = p.add_run(bold_lead)
        r.bold = True
        if size:
            r.font.size = Pt(size)
    r = p.add_run(text)
    r.italic = italic
    if size:
        r.font.size = Pt(size)
    if color:
        r.font.color.rgb = color
    if align:
        p.alignment = align
    return p


def bullet(doc, text, bold_lead=None):
    p = doc.add_paragraph(style="List Bullet")
    p.paragraph_format.space_after = Pt(1)
    if bold_lead:
        p.add_run(bold_lead).bold = True
    p.add_run(text)
    return p


def shade(cell, hex_fill):
    tcPr = cell._tc.get_or_add_tcPr()
    shd = OxmlElement("w:shd")
    shd.set(qn("w:val"), "clear")
    shd.set(qn("w:color"), "auto")
    shd.set(qn("w:fill"), hex_fill)
    tcPr.append(shd)


def table(doc, rows, widths_cm, size=8.5, header_fill="2457C5"):
    t = doc.add_table(rows=len(rows), cols=len(rows[0]))
    t.style = "Table Grid"
    t.alignment = WD_TABLE_ALIGNMENT.CENTER
    for i, row in enumerate(rows):
        for j, val in enumerate(row):
            c = t.cell(i, j)
            c.width = Cm(widths_cm[j])
            c.text = ""
            p = c.paragraphs[0]
            p.paragraph_format.space_after = Pt(0)
            r = p.add_run(str(val))
            r.font.size = Pt(size)
            if i == 0:
                r.bold = True
                r.font.color.rgb = RGBColor(0xFF, 0xFF, 0xFF)
                shade(c, header_fill)
    doc.add_paragraph().paragraph_format.space_after = Pt(0)
    return t


def cover_line(doc, title, subtitle):
    p = doc.add_paragraph()
    r = p.add_run(title)
    r.bold, r.font.size, r.font.color.rgb = True, Pt(17), INK
    p.paragraph_format.space_after = Pt(0)
    para(doc, subtitle, size=9.5, color=MUTED)
    para(doc, TEAM, size=8.5, color=MUTED)


# ================================================================== DESIGN NOTE
def design_note():
    doc = new_doc()
    cover_line(doc, "SecureVault Micro-Finance: Security Design Note",
               "CSC232 Information Security, Fall 2026 · Final Lab Project · COMSATS University Islamabad")

    doc.add_heading("1. Scope and stakeholders", 1)
    para(doc, "A small internal web application (login, customer records, loan approval) on a 3-machine office network "
              "(one server, two workstations), serving 500 customers and a handful of staff. Every control below is "
              "traced to the stakeholder it serves. Implementation: Python/Flask app over HTTPS, SQLite, the "
              f"`cryptography`, `argon2-cffi` and `pyotp` libraries; {TESTS_PASSED} automated security tests pass.")
    table(doc, [
        ["Stakeholder", "What they need", "How the design serves it"],
        ["Loan officers", "Fast access, quick approve/reject",
         "One sign-in per shift (8 h, 30 min idle), one-click decisions up to PKR 250k, CNIC search via blind index"],
        ["Customers", "Confidential PII, no account takeover",
         "PII encrypted per field (AES-256-GCM), own-record-only access, Argon2id + mandatory TOTP, lockout"],
        ["Compliance / audit", "Complete tamper-evident trail",
         "Every login/view/decision in an HMAC-chained log; Ed25519-signed decisions; CSV export; break-glass PII reveal"],
        ["IT operations", "Availability with low maintenance",
         "Default-deny firewall, hardening scripts, nightly integrity check, ArpGuard, no PII access for IT"],
    ], [3.0, 4.0, 10.4])

    doc.add_heading("2. Authentication and credential security", 1)
    para(doc, f"Passwords are hashed with Argon2id (m = 19 MiB, t = 2, p = 1, 16-byte random salt). Measured on our "
              f"hardware one hash takes {ARGON_MS:.0f} ms: a user does not notice, but an offline attacker drops from "
              f"{MD5_RATE:,.0f} MD5 guesses/s to about {ARGON_RATE:.0f}/s per core. Policy follows NIST 800-63B: 12+ "
              "characters, no composition rules, breached/common passwords and the username rejected. Unknown users are "
              "checked against a dummy hash so timing does not reveal valid usernames, and every failure shows one "
              "generic message.", "Passwords. ")
    para(doc, "TOTP (RFC 6238) is mandatory for every role; staff are enrolled in person and customers at first sign-in "
              "(QR code). Codes are single-use (replay of a captured code is rejected). Five failed password or TOTP "
              "attempts lock the account for 15 minutes, and 20 attempts per minute per IP are allowed (password "
              "spraying). Officers re-enter a fresh code only for loans above PKR 250,000.", "Multi-factor. ")
    para(doc, "bcrypt (not memory-hard; GPUs still efficient), PBKDF2-SHA256 at 600k iterations "
              f"({b('PBKDF2'):.0f} ms per login, still GPU-friendly), Argon2id at 64 MiB/t=3 ({ARGON_64:.0f} ms: "
              "5x slower logins on our modest PCs for a small gain), SMS OTP (SIM-swap, cost) and MFA only for staff "
              "(customers asked explicitly for takeover protection).", "Rejected: ")

    doc.add_heading("3. Data protection: what is encrypted, with what, and why", 1)
    table(doc, [
        ["Data", "Mechanism", "Why this and not one algorithm everywhere"],
        ["Passwords", "Argon2id (one-way hash)", "Never need decrypting; must be slow to guess"],
        ["Customer PII at rest (name, CNIC, phone, income, repayment history), TOTP seeds",
         "AES-256-GCM per field, 96-bit random nonce, AAD = table:row:column",
         f"Must be decrypted for officers; authenticated (tamper = error); AES-NI makes it {AES_FIELD_US:.1f} µs per field"],
        ["Key hierarchy", "256-bit master key → HKDF-SHA256 → KEK wraps the AES-256 DEK; separate sub-keys",
         "Key rotation re-wraps 32 bytes instead of re-encrypting every row; one key per purpose"],
        ["CNIC lookup", "HMAC-SHA256 blind index", "Officers search by CNIC without decrypting 500 rows"],
        ["Traffic in transit", "TLS 1.2+ only, ECDHE + AES-GCM / ChaCha20, ECDSA P-256 cert from our lab CA",
         "Forward secrecy; a captured packet is ciphertext (entropy 7.94 bits/byte in our capture)"],
        ["Loan decisions", "Ed25519 digital signature per officer", "Authenticity + non-repudiation (asymmetric)"],
    ], [4.2, 5.6, 7.6])
    para(doc, "Symmetric crypto (AES, HMAC) is used wherever one party both writes and reads: it is fast and small. "
              "Asymmetric crypto is used where a second party must verify without being able to forge: officers sign "
              "decisions with private keys, while auditors and a regulator verify with public keys; TLS uses ECDHE for key "
              f"agreement and ECDSA for server identity. Ed25519 was chosen over RSA-3072 at equal ~128-bit strength: "
              f"signing {ED_SIGN:.3f} ms vs {RSA_SIGN:.2f} ms and key generation {ED_GEN:.3f} ms vs {RSA_GEN:.0f} ms on our "
              "hardware. Key generation, encryption and decryption run end to end in scripts/demo_crypto.py.",
              "Symmetric vs asymmetric. ")

    doc.add_heading("4. Integrity and session security", 1)
    bullet(doc, " the canonical JSON of each decision (loan, amount, term, outcome, reason, officer, time) is signed. "
                "Changing any field invalidates the signature; the auditor screen shows INVALID.", "Loan decisions:")
    bullet(doc, " entry n stores HMAC-SHA256(key, hash(n-1) ‖ entry n). An edited, inserted or deleted row breaks the "
                "chain at that row; without the key a valid chain cannot be rebuilt.", "Audit log:")
    bullet(doc, " Flask's cookie signature upgraded from HMAC-SHA1 to HMAC-SHA256; it carries only a random session id "
                "and CSRF token. The role lives server-side. A modified cookie is logged and treated as logged out; a "
                "cookie replayed from another browser (User-Agent binding) is revoked. CSRF tokens on every POST, "
                "SameSite=Strict, HttpOnly, Secure; CSP, HSTS, X-Frame-Options and no-store headers.", "Sessions:")
    para(doc, "Prevention (RBAC, MFA, triggers that block UPDATE/DELETE, firewall) stops the attacks we expect. "
              "Detection (signatures, hash chain, GCM tags, ArpGuard) catches the ones that get past prevention, such as "
              "a DB administrator who drops the triggers. We demonstrated exactly that: all three edits were blocked "
              "first, then detected after the triggers were removed. Prevention without detection fails silently; "
              "detection without prevention only reports damage after it happens.", "Detect vs prevent: why both. ")

    doc.add_heading("5. Access control: RBAC with ownership checks", 1)
    table(doc, [
        ["Permission", "Customer", "Loan officer", "Auditor", "IT ops"],
        ["Own record / apply for loan", "✔ (own id only)", "", "", ""],
        ["Read customer PII", "", "✔ (every view logged)", "masked; break-glass with reason", "✘"],
        ["Approve / reject loans", "", "✔ (signed; step-up > 250k)", "", ""],
        ["Read audit trail, verify signatures, export", "", "✘", "✔ (read-only)", "chain status only"],
        ["Unlock accounts, end sessions", "", "", "", "✔"],
    ], [5.6, 2.4, 3.6, 3.6, 2.2])
    para(doc, "RBAC maps one-to-one to the four stakeholder groups and is easy to review. DAC was rejected because officers "
              "could re-share records; full MAC labels were rejected as too much administration for five staff, but we "
              "borrow its idea for PII (masked by default). Ownership checks (a customer reaches only their own id) make "
              "it a small RBAC + ABAC hybrid. Officers cannot read the audit trail and IT cannot read PII (separation "
              "of duties).")

    doc.add_heading("6. Network and endpoint defence", 1)
    para(doc, "Server firewall: default-deny inbound; only TCP 8443 from 192.168.56.0/24; HTTP 80, SMB, NetBIOS, RDP and "
              "WinRM explicitly blocked; dropped packets logged (network/firewall_server.ps1, ufw equivalent for Linux). "
              "Workstations: inbound deny, outbound SMB to non-lab addresses blocked, static ARP entry for the server. "
              "Hardening baseline (harden_windows.ps1, read-only check harden_audit.ps1): SMBv1 off, Defender + ASR "
              "rules against Office/e-mail payloads, lockout policy, RDP off, 10-minute screen lock, logon auditing, "
              "BitLocker. Detection: network/arp_guard.py (pcap, live or ARP-table mode) detects ARP spoofing; "
              "sniff_inspect.py shows a cleartext password on port 80 versus unreadable TLS on 8443.")
    para(doc, "The three-machine lab was run live on an isolated network (three Linux nodes on a private 192.168.56.0/24 "
              "bridge, no connection to any real network; network/docker/run_live_lab.sh). A real arpspoof attack from "
              "the attacker node poisoned the victim's ARP cache (the server's MAC flips to the attacker's); arp_guard "
              "--live raised CRITICAL on the first spoofed packet and an unsolicited-flood ALERT, and a static ARP entry "
              "then held the real server MAC despite the ongoing attack. The server's net.ipv4 hardening and gateway-MAC "
              "pin from harden_linux_server.sh were applied and verified on the node (run_hardening_node.sh); the ufw / "
              "systemd / fail2ban parts of that baseline belong on a full VM and are listed in dry-run. Screenshots: "
              "End-to-End Test Report, 'Live network lab'.", "Live run. ")

    doc.add_heading("7. Trade-offs we accepted", 1)
    para(doc, "Officers sign in once per shift and approve routine loans in one click; the 30-minute idle timeout "
              "protects an unattended PC. Friction is added only where the damage is large (a fresh TOTP above "
              "PKR 250k, about 2% of our demo queue by count but most of the money at risk). Cost: an extra 5 seconds "
              "on large loans. Rejected: TOTP on every decision (too slow for a queue of 20 a day) and no MFA "
              "(one phished password = full takeover).", "Security vs usability. ")
    para(doc, "Auditors need to review decisions, not identities. They see amounts, outcomes, reasons, officers and "
              "signature status in full, with customer name and CNIC masked. A break-glass reveal needs a written "
              "justification (e.g. a regulator case number) and is itself logged. The audit log stores IDs only, never "
              "PII, so it can be exported without leaking customer data. Customers keep confidentiality; compliance "
              "keeps a complete, verifiable trail.", "Confidentiality vs auditability. ")
    para(doc, f"All choices were measured on our own hardware (scripts/benchmark.py): Argon2id {ARGON_MS:.0f} ms per login, "
              f"AES-256-GCM {AES_MBPS:,.0f} MB/s, Ed25519 signing {ED_SIGN:.3f} ms. Strong settings cost almost nothing "
              "here, so we did not trade strength away; we only rejected the 64 MiB Argon2id profile because it multiplied "
              "login cost for little gain.", "Performance vs strength. ")
    para(doc, "ArpGuard raises CRITICAL on the first spoofed packet for the two protected addresses (server, gateway), "
              "which never change in our lab, so there is no false-alarm cost. For other hosts one MAC change is only "
              "INFO (DHCP, new laptop: shown by the printer in our capture); an alert needs ≥2 changes in 60 s or ≥5 "
              "unsolicited replies in 10 s, which a poisoner must produce to keep the cache poisoned. Alerts are "
              "de-duplicated for 60 s. Result on our capture: 2 CRITICAL + 2 ALERT for the attacker, 1 INFO for the "
              "printer, 0 false alerts. The live isolated run (above) reproduced this: 1 CRITICAL + 1 ALERT against a "
              "real arpspoof attack, 0 false alerts.", "Detection vs false alarms. ")

    doc.add_heading("8. Adverse conditions demonstrated", 1)
    table(doc, [
        ["Condition", "What happened", "Evidence"],
        ["Cracked password", "MD5 hash cracked in < 1 ms; Argon2id 53,000x slower; with the real password, TOTP stops "
                             "the attacker and 5 wrong codes lock the account", "attack_password_crack.py"],
        ["Modified cookie", "Edited signature, forged {'role':'auditor'}, replay from another browser: all rejected "
                            "and logged", "attack_cookie_tamper.py, web_12"],
        ["Intercepted packet", "Port 80: password readable; 8443: ciphertext only", "sniff_inspect.py"],
        ["Forged email", "SPF/DKIM/DMARC fail, look-alike domain, mismatched link: risk score 21 → quarantine",
         "header_check.py"],
        ["DB tampering by insider", "Blocked by triggers; after bypass, signature, chain and GCM tag all flag it",
         "attack_tamper_db.py, web_21–24"],
    ], [3.2, 10.0, 4.2])

    doc.add_heading("9. What we deliberately did not defend against (this iteration)", 1)
    for lead, text in [
        ("Real-time phishing proxies (AitM) ", "that relay a live TOTP code: needs FIDO2/WebAuthn keys (about PKR 8,000 "
                                               "per officer); likelihood is low for a 500-customer start-up today."),
        ("A fully compromised server administrator ", "holding both the database and master.key. Next step: key in "
                                                      "TPM/DPAPI or an HSM, two-person rule for key access."),
        ("Volumetric DDoS ", "beyond the per-IP rate limit: the app is internal to the office network."),
        ("Audit-log tail truncation ", "by root: partly covered by exporting the chain head; full fix is an external "
                                       "write-once anchor."),
        ("Supply-chain compromise ", "of Python packages: pinned versions only; hash-pinned installs next."),
    ]:
        bullet(doc, text, lead)

    doc.add_heading("10. Top-three threats and mitigations", 1)
    table(doc, [["Threat", "Likelihood", "Impact", "Risk", "Mitigation in place", "Residual risk / next step"]] +
          [list(t) for t in THREATS], [3.0, 2.4, 2.2, 1.3, 5.4, 3.1], size=7.5)

    doc.add_heading("11. Source code repository", 1)
    para(doc, "The complete, commented source code and configuration for every component above "
              "(authentication, encryption, integrity, access control, network defence and the phishing "
              "exercise), together with this design note, the threat table and the phishing report, is "
              "published at:")
    para(doc, REPO_URL, bold_lead="Repository: ")
    para(doc, "Keys, the live database instance and the real phishing participant list are deliberately "
              "excluded from the repository.", italic=True, size=8.5)
    out = DOCS / "SecureVault_Design_Note.docx"
    doc.save(out)
    return out


# ================================================================== THREAT TABLE (standalone)
def threat_table():
    doc = new_doc(margin_cm=1.5)
    sec = doc.sections[0]
    sec.orientation = 1
    sec.page_width, sec.page_height = sec.page_height, sec.page_width
    cover_line(doc, "Threat & Mitigation Table", "SecureVault Micro-Finance · top three threats to our specific design")
    table(doc, [["Threat", "Likelihood", "Impact", "Risk", "Mitigation in place (implemented and demonstrated)",
                 "Residual risk / next iteration"]] + [list(t) for t in THREATS],
          [4.0, 3.4, 3.2, 1.6, 8.8, 5.6], size=9)
    para(doc, "Rating scale: Likelihood and Impact each Low / Medium / High for a 500-customer micro-finance start-up on a "
              "3-machine office network. Risk = combination, used to order our effort.", size=8.5, color=MUTED)
    out = DOCS / "SecureVault_Threat_Mitigation_Table.docx"
    doc.save(out)
    return out


# ================================================================== PHISHING REPORT
SOLO = bool(_team.get("phish_self_run", _team.get("solo")))   # exercise self-run with one participant


def reveal_text(data):
    """Observations derived only from the recorded events; nothing is assumed."""
    n, rows = data["participants"], data["rows"]
    c, sub, rep = data["clicked"], data["submitted"], data["reported"]
    out = [f"Of {n} participant{'s' if n > 1 else ''}, {c} opened the link, {sub} submitted the sign-in form and "
           f"{rep} reported the email."]
    times = [r["seconds_click_to_submit"] for r in rows if r["seconds_click_to_submit"] is not None]
    if times:
        out.append(f"Time from opening the page to submitting: {min(times)}–{max(times)} s. A look-alike page was "
                   "convincing enough to be completed quickly, before the address bar was checked.")
    if sub:
        out.append("On a real phishing page that submission would have handed over the password. This is the exact "
                   "case SecureVault's mandatory TOTP is built for: the stolen password alone does not open the account.")
    elif c:
        out.append("The link was opened but the form was not submitted: the page itself raised enough doubt. Opening "
                   "a link is still a risk (drive-by downloads, NTLM leaks via file:// links), which the workstation "
                   "firewall and ASR rules address.")
    else:
        out.append("The link was not opened during the exercise window (19 December 2026), so no credentials would have "
                   "been exposed. The log records behaviour, not reasons: a busy recipient who simply ignores the email "
                   "and one who recognised the red flags look the same, which is why the report rate matters too.")
    if rep < n:
        out.append(f"{n - rep} participant{'s' if n - rep > 1 else ''} did not report the email. Reporting is what lets "
                   "IT warn everyone else, so the main countermeasure is a one-click report button and a no-blame rule.")
    if n < 3 or SOLO:
        out.append(f"Limitation: with n = {n} the result is indicative, not statistical. "
                   + ("The exercise was self-administered by the team, and every participant knew an exercise would take "
                      "place at some point (informed consent requires that), which biases behaviour; there was also no "
                      "independent facilitator. A real roll-out would cover all staff, be run by security, and repeat "
                      "quarterly with new pretexts." if SOLO else
                      "Participants knew an exercise would happen (informed consent requires it), which biases toward caution."))
    return out


def phishing_report():
    doc = new_doc()
    cover_line(doc, "Phishing-Awareness Exercise Report",
               "SecureVault Micro-Finance · controlled, consented exercise against our own project team")
    doc.add_heading("1. Objective and scope", 1)
    if SOLO:
        para(doc, "All three team members (P1–P3) gave informed consent and were enrolled. The exercise was "
                  "self-administered — one member ran the automated landing server — so there was no independent "
                  "facilitator, which is a stated limitation. No one outside the team was targeted.", "Participants. ")
    para(doc, "Measure how our own team reacts to a realistic credential-phishing email aimed at loan officers, and turn "
              "the result into countermeasures. Targets: only the consenting members of our project team. Never real "
              "customers, real organisations or anyone who did not sign the consent form. Everything ran on the lab "
              "network (landing page on the lab server, port 8081).")
    doc.add_heading("2. Consent and safeguards", 1)
    for t in ["Each participant signed the informed-consent form (Appendix / SecureVault_Consent_Form.docx) before the "
              "7-day window was set. They knew an email would arrive but not when or what it would say.",
              "The landing page cannot collect passwords: the password box has no name attribute, so the browser never "
              "sends it. The server records only token, event (clicked/submitted) and time. No IP or browser data.",
              "Links are random per-participant tokens; generate_links.py refuses anyone without consent = Y.",
              "Participants could withdraw at any time; results are reported by participant ID only; the token map is "
              "deleted after reporting; a debrief page explains the red flags right after a submit.",
              "The landing server logged events automatically, so no person had to watch the results live." if SOLO
              else "A facilitator who is not a target ran the exercise."]:
        bullet(doc, t)
    doc.add_heading("3. What was sent", 1)
    para(doc, "Pretext: \"[Action required] Your two-step verification expires today\" from \"SecureVault IT Service "
              "Desk\" <it-support@securevau1t-lab.com>. It combines the levers that work on busy officers: authority (IT), "
              "urgency (5 PM today), threat (suspension, blocked approvals), and a plausible task (MFA re-enrolment), "
              "with deliberate red flags for the debrief: look-alike domain (1 for l), generic greeting, a link that is "
              "not https://securevault.lab, a request for the password, and failing SPF/DKIM/DMARC.")
    for img, cap in (("phish_01_email_as_received.png", "Figure 1. The simulated email."),
                     ("phish_02_landing_page.png", "Figure 2. Landing page (records the click only).")):
        if (SS / img).exists():
            doc.add_picture(str(SS / img), width=Cm(11.5))
            para(doc, cap, size=8.5, italic=True, color=MUTED)
    doc.add_heading("4. Results", 1)
    results_file = RES / "phishing_results.json"
    data = json.loads(results_file.read_text()) if results_file.exists() else None
    if data and data["participants"]:
        n = data["participants"]
        rows = [["Participant", "Clicked link", "Submitted form", "Reported to security", "Click→submit (s)"]]
        for r in data["rows"]:
            rows.append([r["participant"], "yes" if r["clicked"] else "no", "yes" if r["submitted"] else "no",
                         "yes" if r["reported"] else "no", r["seconds_click_to_submit"] or "–"])
        table(doc, rows, [3, 3, 3, 4, 3.5])
        para(doc, f"Click rate {data['clicked']}/{n}, submit rate {data['submitted']}/{n}, report rate "
                  f"{data['reported']}/{n}.", "Summary: ")
    else:
        table(doc, [["Participant", "Clicked link", "Submitted form", "Reported to security", "Time to report"],
                    ["P1", "", "", "", ""], ["P2", "", "", "", ""], ["P3", "", "", "", ""]], [3, 3, 3, 4, 3.5])
        para(doc, "Fill this table after the exercise window closes: run python phishing/report_results.py and rebuild "
                  "this document with python docs/build_docs.py (it fills itself from results/phishing_results.json).",
             "To complete: ", color=RGBColor(0xB4, 0x23, 0x18))
    doc.add_heading("5. What the exercise reveals", 1)
    if data and data["participants"]:
        for t in reveal_text(data):
            para(doc, t)
    else:
        para(doc, "Generated automatically from results/phishing_results.json once the exercise has run.",
             "Pending: ", color=RGBColor(0xB4, 0x23, 0x18))
    para(doc, "Whatever the click rate, the design already limits the damage of a submitted password: the attacker still "
              "needs the TOTP code (demonstrated in attack_password_crack.py), and five wrong codes lock the account.")
    doc.add_heading("6. Forged-email detection (adverse condition)", 1)
    para(doc, "phishing/header_check.py scores a raw email. On the exercise email it found SPF softfail, DKIM none, DMARC "
              "fail, From/Return-Path mismatch, Reply-To to another domain, a look-alike domain, a link whose text says "
              "securevault.lab but points elsewhere, pressure wording and a password request: risk score 21 → quarantine.")
    if (SS / "term_17_header_check.png").exists():
        doc.add_picture(str(SS / "term_17_header_check.png"), width=Cm(15))
    doc.add_heading("7. Countermeasures we recommend", 1)
    for lead, t in [
        ("Technical: ", "publish SPF, DKIM and DMARC p=reject for the real domain; tag external mail with an [EXTERNAL] "
                        "banner; block look-alike domains at the mail gateway; Defender ASR rules against Office/e-mail "
                        "payloads; outbound SMB blocked (already in firewall_workstation.ps1)."),
        ("Authentication: ", "keep mandatory TOTP; move officers to FIDO2/WebAuthn keys next, which phishing pages cannot "
                             "relay; MFA (re-)enrolment only in person with IT, never by email link."),
        ("Process: ", "a one-click \"Report phishing\" button and a no-blame rule; IT never asks for passwords or codes; "
                      "any urgent account request is verified by phone on a known number."),
        ("Training: ", "10-minute debrief of the red flags (email_redflags.html); repeat the exercise each quarter with a "
                       "new pretext and track click and report rates over time. Goal: report rate above click rate."),
    ]:
        bullet(doc, t, lead)
    out = DOCS / "SecureVault_Phishing_Exercise_Report.docx"
    doc.save(out)
    return out


def consent_form():
    doc = new_doc(size=11)
    src = (ROOT / "phishing" / "consent_form.md").read_text(encoding="utf-8").splitlines()
    for line in src:
        if line.startswith("# "):
            p = doc.add_paragraph()
            r = p.add_run(line[2:])
            r.bold, r.font.size, r.font.color.rgb = True, Pt(16), INK
        elif re.match(r"^\d\. ", line):
            doc.add_paragraph(re.sub(r"\*\*(.*?)\*\*", r"\1", line[3:]), style="List Number")
        elif line.startswith("| ") and "---" not in line and line.strip() != "| | |":
            cells = [c.strip() for c in line.strip("|").split("|")]
            t = doc.add_table(rows=1, cols=2)
            t.style = "Table Grid"
            t.cell(0, 0).text, t.cell(0, 1).text = cells[0], ""
            t.cell(0, 0).width, t.cell(0, 1).width = Cm(6), Cm(10)
        elif line.strip() and not line.startswith("|"):
            doc.add_paragraph(re.sub(r"\*\*(.*?)\*\*", r"\1", line))
    out = DOCS / "SecureVault_Consent_Form.docx"
    doc.save(out)
    return out


# ================================================================== PRESENTATION
def _phish_summary():
    f = RES / "phishing_results.json"
    d = json.loads(f.read_text()) if f.exists() else None
    if not d or not d["participants"]:
        return "pending"
    return (f"n={d['participants']}: {d['clicked']} clicked, {d['submitted']} submitted, {d['reported']} reported"
            + (" (self-run, small team — indicative)" if SOLO else ""))


def presentation():
    prs = Presentation()
    prs.slide_width, prs.slide_height = Inches(13.333), Inches(7.5)
    blank = prs.slide_layouts[6]
    C_INK, C_BRAND, C_MUTED = PRGB(0x1D, 0x24, 0x30), PRGB(0x24, 0x57, 0xC5), PRGB(0x5C, 0x6B, 0x80)
    C_BG, C_RED = PRGB(0xF5, 0xF7, 0xFA), PRGB(0xB4, 0x23, 0x18)

    def text(slide, x, y, w, h, content, size=16, color=C_INK, bold=False, align=None):
        tb = slide.shapes.add_textbox(Inches(x), Inches(y), Inches(w), Inches(h))
        tf = tb.text_frame
        tf.word_wrap = True
        items = content if isinstance(content, list) else [content]
        for i, item in enumerate(items):
            p = tf.paragraphs[0] if i == 0 else tf.add_paragraph()
            lead, rest = (item if isinstance(item, tuple) else (None, item))
            if lead:
                r = p.add_run()
                r.text, r.font.bold, r.font.size, r.font.color.rgb = lead, True, PPt(size), C_BRAND
            r = p.add_run()
            r.text, r.font.size, r.font.color.rgb, r.font.bold = rest, PPt(size), color, bold
            p.space_after = PPt(6)
            if align:
                p.alignment = align
        return tb

    def slide(title, kicker=None):
        s = prs.slides.add_slide(blank)
        bar = s.shapes.add_shape(MSO_SHAPE.RECTANGLE, 0, 0, prs.slide_width, Inches(0.12))
        bar.fill.solid()
        bar.fill.fore_color.rgb = C_BRAND
        bar.line.fill.background()
        if kicker:
            text(s, 0.6, 0.35, 12, 0.4, kicker.upper(), 12, C_BRAND, True)
        text(s, 0.6, 0.65, 12.2, 0.9, title, 28, C_INK, True)
        return s

    def pic(s, name, x, y, w=None, h=None):
        path = SS / name if (SS / name).exists() else DOCS / name
        if path.exists():
            s.shapes.add_picture(str(path), Inches(x), Inches(y), Inches(w) if w else None, Inches(h) if h else None)

    # 1 title
    s = prs.slides.add_slide(blank)
    bg = s.shapes.add_shape(MSO_SHAPE.RECTANGLE, 0, 0, prs.slide_width, prs.slide_height)
    bg.fill.solid()
    bg.fill.fore_color.rgb = C_INK
    bg.line.fill.background()
    text(s, 0.8, 2.2, 11.5, 1.2, "SecureVault Micro-Finance", 44, PRGB(0xFF, 0xFF, 0xFF), True)
    text(s, 0.8, 3.3, 11.5, 0.8, "Designing and defending end-to-end security for a micro-loan start-up", 22,
         PRGB(0xB9, 0xCB, 0xF0))
    text(s, 0.8, 4.6, 11.5, 1.2, ["CSC232 Information Security · Final Lab Project · Fall 2026",
                                  TEAM_SHORT], 16, PRGB(0xC8, 0xD2, 0xE0))

    # 2 stakeholders
    s = slide("Four stakeholders, four different needs", "The problem")
    rows = [("Loan officers", "fast access, quick decisions", "one sign-in per shift · one-click ≤ PKR 250k · CNIC search"),
            ("Customers", "confidential PII, no takeover", "AES-256-GCM per field · own record only · Argon2id + TOTP"),
            ("Compliance", "tamper-evident trail", "HMAC hash-chained log · Ed25519-signed decisions · CSV export"),
            ("IT operations", "available, low maintenance", "default-deny firewall · hardening scripts · ArpGuard · nightly check")]
    for i, (who, need, how) in enumerate(rows):
        y = 1.8 + i * 1.25
        box = s.shapes.add_shape(MSO_SHAPE.ROUNDED_RECTANGLE, Inches(0.6), Inches(y), Inches(12.1), Inches(1.05))
        box.fill.solid()
        box.fill.fore_color.rgb = C_BG
        box.line.color.rgb = PRGB(0xE3, 0xE8, 0xEF)
        text(s, 0.85, y + 0.12, 2.6, 0.8, who, 18, C_BRAND, True)
        text(s, 3.4, y + 0.15, 3.3, 0.8, need, 15, C_MUTED)
        text(s, 6.7, y + 0.15, 5.9, 0.8, how, 15, C_INK)

    # 3 architecture
    s = slide("Architecture: 3 machines, one HTTPS service", "Design")
    pic(s, "architecture.png", 0.9, 1.55, w=11.5)

    # 4 authentication
    s = slide("Authentication: a stolen password is not enough", "1 · Authentication")
    text(s, 0.6, 1.7, 6.2, 5, [("Argon2id ", f"m=19 MiB, t=2: {ARGON_MS:.0f} ms per login on our PC"),
                               ("Offline attacker: ", f"{MD5_RATE:,.0f}/s for MD5 → {ARGON_RATE:.0f}/s for Argon2id"),
                               ("TOTP for every role, ", "single-use codes (replay rejected)"),
                               ("Lockout ", "5 failures → 15 min; 20 tries/min per IP"),
                               ("Step-up ", "fresh code only for loans > PKR 250k"),
                               ("Rejected: ", "SHA-256/MD5, bcrypt, SMS OTP, MFA for staff only")], 16)
    pic(s, "term_05_password_crack.png", 6.9, 1.55, w=6.0)

    # 5 data protection
    s = slide("Data protection: encrypted at rest and in transit", "2 · Cryptography")
    text(s, 0.6, 1.7, 5.6, 5, [("At rest: ", "AES-256-GCM per field, AAD = row + column (moving ciphertext fails)"),
                               ("Keys: ", "master → HKDF → KEK wraps DEK (envelope; cheap rotation)"),
                               ("In transit: ", "TLS 1.2+, ECDHE + AES-GCM, ECDSA P-256 lab CA, HSTS"),
                               ("Signatures: ", f"Ed25519 sign {ED_SIGN:.3f} ms vs RSA-3072 {RSA_SIGN:.1f} ms"),
                               ("Why not one algorithm: ", "hash for passwords, AEAD for data, signatures for proof")], 16)
    pic(s, "term_03_crypto_demo_1.png", 6.4, 1.55, w=6.5)

    # 6 integrity
    s = slide("Integrity: blocked first, detected if bypassed", "3 · Integrity")
    pic(s, "term_08_db_tamper.png", 0.5, 1.6, w=6.4)
    pic(s, "web_21_TAMPER_decisions_signature_invalid.png", 7.1, 1.6, w=5.8)
    text(s, 0.6, 6.4, 12, 0.8, "Triggers block the edit → insider drops triggers → Ed25519 signature, HMAC chain and "
                               "GCM tag all flag it. Cookies: HMAC-SHA256, server-side role, UA binding.", 14, C_MUTED)

    # 7 access control
    s = slide("Access control: RBAC + ownership checks", "4 · Access control")
    rows = [["", "Customer", "Officer", "Auditor", "IT ops"], ["Own record / apply", "✔", "", "", ""],
            ["Customer PII", "", "✔ logged", "masked · break-glass", "✘"], ["Decide loans", "", "✔ signed", "", ""],
            ["Audit trail / verify", "", "✘", "✔ read-only", "status"], ["Unlock / end sessions", "", "", "", "✔"]]
    tbl = s.shapes.add_table(len(rows), 5, Inches(0.6), Inches(1.7), Inches(7.2), Inches(3.4)).table
    for i, r in enumerate(rows):
        for j, v in enumerate(r):
            c = tbl.cell(i, j)
            c.text = v
            for run in c.text_frame.paragraphs[0].runs:
                run.font.size = PPt(14)
    text(s, 0.6, 5.4, 7.2, 1.8, ["DAC rejected (officers could re-share); MAC too heavy for 5 staff, so PII is masked by "
                                 "default instead. Every denial is logged."], 14, C_MUTED)
    pic(s, "web_10_customer_denied_other_record.png", 8.1, 1.7, w=4.8)

    # 8 network
    s = slide("Network & endpoint: firewall, hardening, ARP-spoof detection", "5 · Network")
    text(s, 0.6, 1.7, 5.4, 5, [("Firewall: ", "default deny; only 8443 from lab subnet; 80/SMB/RDP blocked; drops logged"),
                               ("Hardening: ", "SMBv1 off, Defender + ASR, lockout, RDP off, screen lock, BitLocker"),
                               ("ArpGuard: ", "CRITICAL on 1st spoof of server/gateway; 1 MAC change elsewhere = INFO"),
                               ("Live run: ", "real arpspoof on an isolated 3-node Docker lab → CRITICAL + ALERT, cache poisoned then held by static pin, 0 false alerts")], 15)
    pic(s, "term_18_arp_live_detect.png", 6.2, 1.7, w=6.9)

    # 9 phishing
    s = slide("Human layer: consented phishing exercise", "6 · People")
    text(s, 0.6, 1.7, 6.0, 5, [("Scope: ", "our three consenting team members, self-run, lab server only" if SOLO else "our own team only, signed consent, lab server only"),
                               ("Pretext: ", "\"Your two-step verification expires today\" from a look-alike IT domain"),
                               ("Safe by design: ", "page cannot receive passwords; logs click/submit time only"),
                               ("Results: ", _phish_summary()),
                               ("Countermeasures: ", "DMARC p=reject, [EXTERNAL] tag, report button, FIDO2 next, "
                                                     "quarterly re-test")], 15)
    pic(s, "phish_01_email_as_received.png", 6.8, 1.6, w=6.0)

    # 10 trade-offs
    s = slide("Trade-offs we accepted, and why", "Evaluation")
    quads = [("Security vs usability", "One sign-in per shift, one click ≤ 250k; fresh TOTP only where the money is."),
             ("Confidentiality vs auditability", "Auditors see every decision, but identities stay masked; break-glass "
                                                 "needs a reason and is logged."),
             ("Performance vs strength", f"Measured: Argon2id {ARGON_MS:.0f} ms, AES-GCM {AES_MBPS:,.0f} MB/s, Ed25519 "
                                         f"{ED_SIGN:.2f} ms. Strong crypto is affordable here."),
             ("Detection vs false alarms", "Zero-tolerance on the 2 protected addresses; elsewhere alert only on "
                                           "flapping or floods, not a single change.")]
    for i, (h, t) in enumerate(quads):
        x, y = 0.6 + (i % 2) * 6.2, 1.7 + (i // 2) * 2.7
        box = s.shapes.add_shape(MSO_SHAPE.ROUNDED_RECTANGLE, Inches(x), Inches(y), Inches(5.9), Inches(2.4))
        box.fill.solid()
        box.fill.fore_color.rgb = C_BG
        box.line.color.rgb = PRGB(0xE3, 0xE8, 0xEF)
        text(s, x + 0.25, y + 0.2, 5.4, 0.5, h, 19, C_BRAND, True)
        text(s, x + 0.25, y + 0.85, 5.4, 1.5, t, 15)

    # 11 threat table
    s = slide("Top three threats and mitigations", "7 · Threat review")
    rows = [["Threat", "L / I", "Mitigation", "Residual"]] + [
        [t[0][4:], f"{t[1].split(':')[0]} / {t[2].split(':')[0]}", t[4][:170] + "…", t[5].split(".")[0]] for t in THREATS]
    tbl = s.shapes.add_table(4, 4, Inches(0.5), Inches(1.6), Inches(12.3), Inches(5.3)).table
    for j, w in enumerate((3.0, 1.3, 5.6, 2.4)):
        tbl.columns[j].width = Inches(w)
    for i, r in enumerate(rows):
        for j, v in enumerate(r):
            c = tbl.cell(i, j)
            c.text = v
            for p in c.text_frame.paragraphs:
                for run in p.runs:
                    run.font.size = PPt(12 if i else 14)

    # 12 adverse conditions
    s = slide("Under attack, it degrades gracefully", "Robustness")
    items = [("Cracked password → ", "TOTP blocks; 5 wrong codes lock the account"),
             ("Modified cookie → ", "signature fails, logged, user signed out cleanly"),
             ("Intercepted packet → ", "TLS ciphertext only (entropy 7.94 bits/byte)"),
             ("Forged email → ", "header check: DMARC fail + look-alike → quarantine"),
             ("Insider DB edit → ", "blocked; if bypassed, 3/3 tamper checks fire"),
             ("Tests: ", f"{TESTS_PASSED} automated security tests pass")]
    text(s, 0.6, 1.7, 6.2, 5, items, 17)
    pic(s, "term_06_cookie_tamper.png", 6.9, 1.6, w=6.0)

    # 13 not defended
    s = slide("What we chose not to defend (yet) and why", "Honest limits")
    text(s, 0.6, 1.7, 12, 5, [("AitM phishing proxies ", "relaying live TOTP → FIDO2 keys next (cost, low current likelihood)"),
                              ("Server admin with DB + master key ", "→ TPM/HSM key storage, two-person rule"),
                              ("Volumetric DDoS ", "→ internal network only; rate limiting covers abuse"),
                              ("Audit-log tail truncation by root ", "→ external write-once anchor of the chain head"),
                              ("Package supply chain ", "→ hash-pinned installs")], 18)
    text(s, 0.6, 6.3, 12, 0.6, "Questions?  Live demo: login + MFA · officer decision · auditor verify · tamper · ArpGuard",
         16, C_BRAND, True)

    out = DOCS / "SecureVault_Presentation.pptx"
    prs.save(out)
    return out


# ================================================================== END-TO-END TEST REPORT
def test_report():
    data = json.loads((ROOT / "results" / "e2e_report.json").read_text())
    doc = new_doc()
    cover_line(doc, "End-to-End Test Report",
               f"SecureVault Micro-Finance · {TEAM_SHORT} · run {data['run_at']}")
    para(doc, f"{data['passed']} of {data['total']} checks passed, {data['failed']} failed. "
              f"The {data['unit_tests_passed']} unit and integration tests also pass.", bold_lead="Result: ")
    para(doc, "scripts/e2e_test.py starts from a fresh setup (new keys, new demo data), runs the HTTPS server, and "
              "drives Microsoft Edge through Playwright: it types into the forms and clicks the buttons like a user, "
              "signs in as every role, and runs every attack. Each check is confirmed in the browser and, where it "
              "matters, in the database too (loan status, Ed25519 signature, audit chain). Authenticator codes are "
              "computed from the enrolled TOTP secrets, the same way a phone app does.", bold_lead="Method: ")
    para(doc, "The phishing kit check uses an automated test participant in a throw-away copy of the kit. "
              "It proves the kit works (link, landing page, logging, debrief) and is kept out of the exercise "
              "results in the phishing report.", bold_lead="Note: ", size=9, color=MUTED)
    rows = [["#", "Area", "Check", "Result"]]
    for i, r in enumerate(data["results"], 1):
        rows.append([str(i), r["area"], r["test"], "PASS" if r["pass"] else "FAIL"])
    table(doc, rows, [0.8, 3.4, 10.4, 1.6], size=8.5)
    doc.add_page_break()
    para(doc, "Screenshots taken by the test run", bold_lead=None, size=12)
    caps = [("e2e_07_cookie_tampered.png", "Edited session cookie: rejected, user signed out, event logged."),
            ("e2e_10_tamper_invalid.png", "After direct database tampering the auditor sees loan #10 as Invalid."),
            ("e2e_09_itops_locked.png", "Account locked after 5 failed sign-ins; IT unlock."),
            ("e2e_13_phish_debrief.png", "Phishing kit: the submit leads to the debrief page; no password is sent.")]
    for img, cap in caps:
        if (SS / img).exists():
            doc.add_picture(str(SS / img), width=Cm(13))
            para(doc, cap, size=8.5, color=MUTED, italic=True)

    if (SS / "term_18_arp_live_detect.png").exists():
        doc.add_page_break()
        para(doc, "Live network lab (isolated)", bold_lead=None, size=12)
        para(doc, "The three-machine network lab was run live on a private 192.168.56.0/24 bridge with three Linux nodes "
                  "(server, victim, attacker) and no connection to any real network (network/docker/run_live_lab.sh). A real "
                  "arpspoof attack poisoned the victim's ARP cache; arp_guard --live raised CRITICAL on the first spoofed "
                  "packet, and a static ARP entry then held the real server MAC. The server's network hardening was applied "
                  "and verified on the node (run_hardening_node.sh). This is the live counterpart to the offline pcap result "
                  "in the Design Note.", bold_lead="What ran: ", size=9, color=MUTED)
        for img, cap in (("term_18_arp_live_detect.png", "Victim's live detector: CRITICAL on the first spoofed packet, then the unsolicited-flood ALERT."),
                         ("term_19_arp_live_cache.png", "Victim ARP cache: real server MAC, then poisoned to the attacker, then held by the static pin."),
                         ("term_20_hardening_applied.png", "Server net.ipv4 hardening and gateway-MAC pin applied and verified on the isolated node.")):
            doc.add_picture(str(SS / img), width=Cm(15))
            para(doc, cap, size=8.5, color=MUTED, italic=True)
    out = DOCS / "SecureVault_E2E_Test_Report.docx"
    doc.save(out)
    return out


if __name__ == "__main__":
    for fn in (design_note, threat_table, phishing_report, consent_form, test_report, presentation):
        print("wrote", fn())
