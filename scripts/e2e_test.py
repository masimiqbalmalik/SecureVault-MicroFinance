"""Full end-to-end browser test: every role, every screen, every attack case, and the
phishing click-through. Drives Microsoft Edge with Playwright and checks the database too.

    python scripts/e2e_test.py        -> results/e2e_report.json, screenshots/e2e_*.png

Starts from a fresh setup (new keys, new demo data) so the run is reproducible.
The phishing check runs against a throw-away copy of the kit with an automated test
participant, so it never mixes with the real exercise results.
"""
import csv
import json
import re
import shutil
import sqlite3
import subprocess
import sys
import tempfile
import time
import traceback
from pathlib import Path

import pyotp
from playwright.sync_api import sync_playwright

ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(ROOT))
PY = sys.executable
SS = ROOT / "screenshots"
OUT = ROOT / "results" / "e2e_report.json"
BASE = "https://127.0.0.1:8443"
results = []


def check(area, name, cond, detail=""):
    results.append({"area": area, "test": name, "pass": bool(cond), "detail": str(detail)[:160]})
    print(f"  [{'PASS' if cond else 'FAIL'}] {area}: {name}" + (f"  ({detail})" if detail and not cond else ""))
    return cond


def run(args):
    return subprocess.run([PY] + args, cwd=ROOT, capture_output=True, text=True, encoding="utf-8", errors="replace")


# ---------------------------------------------------------------- fresh state
print("Setting up a fresh system...")
run(["scripts/setup.py", "--reset"])
from app import config, signing  # noqa: E402
from app.crypto_utils import KeyRing, fingerprint  # noqa: E402

CREDS = json.loads((config.INSTANCE_DIR / "demo_credentials.json").read_text())
KR = KeyRing(config.KEYS_DIR)
used = {}


def db():
    con = sqlite3.connect(config.DB_PATH)
    con.row_factory = sqlite3.Row
    return con


def code_for(user, secret=None):
    last = db().execute("SELECT last_totp_step FROM users WHERE username=?", (user,)).fetchone()[0]
    last = max(last, used.get(user, -1))
    while int(time.time()) // 30 <= last:
        time.sleep(30 - time.time() % 30 + 0.5)
    used[user] = int(time.time()) // 30
    return pyotp.TOTP(secret or CREDS[user]["totp_secret"]).now()


def shot(page, name):
    page.screenshot(path=str(SS / f"e2e_{name}.png"), full_page=True)


def flash(page):
    loc = page.locator(".flash")
    return loc.first.inner_text() if loc.count() else ""


def login(page, user, password=None, code=True):
    page.context.clear_cookies()          # always start signed out
    page.goto(f"{BASE}/login")
    page.fill("input[name=username]", user)
    page.fill("input[name=password]", password or CREDS[user]["password"])
    page.click("button.primary")
    if code and CREDS[user]["totp_secret"]:
        page.fill("input[name=code]", code_for(user))
        page.click("button.primary")


def logout(page):
    if page.locator("button.link").count():
        page.click("button.link")


def status_of(page, path):
    r = page.goto(f"{BASE}{path}")
    return r.status


server = subprocess.Popen([PY, "run.py"], cwd=ROOT, stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
time.sleep(4)
SS.mkdir(exist_ok=True)
try:
    with sync_playwright() as p:
        browser = p.chromium.launch(channel="msedge")
        ctx = browser.new_context(ignore_https_errors=True, viewport={"width": 1366, "height": 820})
        page = ctx.new_page()

        # ============================================================ AUTHENTICATION
        A = "Authentication"
        print("\n" + A)
        r = page.goto(f"{BASE}/")
        check(A, "Root redirects to sign-in over HTTPS", page.url.startswith(f"{BASE}/login"), page.url)
        hdr = r.headers
        check(A, "HSTS header present", "strict-transport-security" in hdr)
        check(A, "CSP forbids framing", "frame-ancestors 'none'" in hdr.get("content-security-policy", ""))
        login(page, "officer.amna", password="wrong-password-1", code=False)
        m1 = flash(page)
        login(page, "no.such.user", password="wrong-password-1", code=False)
        m2 = flash(page)
        check(A, "Wrong password shows generic message", "Invalid username or password" in m1, m1)
        check(A, "Unknown user shows the identical message (no enumeration)", m1 == m2, f"{m1!r} vs {m2!r}")
        page.goto(f"{BASE}/login")
        page.fill("input[name=username]", "officer.amna")
        page.fill("input[name=password]", CREDS["officer.amna"]["password"])
        page.click("button.primary")
        check(A, "Correct password leads to authenticator step, not into the app", page.url.endswith("/mfa"), page.url)
        check(A, "App pages unreachable before the code", status_of(page, "/officer") == 200 and "/login" in page.url)
        login(page, "officer.amna", code=False)
        page.fill("input[name=code]", "000000" if pyotp.TOTP(CREDS["officer.amna"]["totp_secret"]).now() != "000000" else "111111")
        page.click("button.primary")
        check(A, "Wrong authenticator code rejected", "not valid" in flash(page), flash(page))
        page.fill("input[name=code]", code_for("officer.amna"))
        page.click("button.primary")
        check(A, "Password + valid code signs in to the officer queue", page.url.endswith("/officer"), page.url)
        shot(page, "01_officer_signed_in")
        logout(page)
        check(A, "Sign out ends the session", status_of(page, "/officer") == 200 and "/login" in page.url)

        # first-login enrolment, reading the key from the page like a phone would
        login(page, "cust.usman", code=False)
        check(A, "First sign-in without an authenticator forces enrolment", page.url.endswith("/mfa/enroll"), page.url)
        check(A, "Enrolment page shows a QR code", page.locator(".qr img").count() == 1)
        secret = page.locator("p.keyline code").inner_text().strip()
        page.fill("input[name=code]", pyotp.TOTP(secret).now())
        page.click("button.primary")
        check(A, "Enrolment with the scanned key completes sign-in", page.url.endswith("/me"), page.url)
        shot(page, "02_customer_after_enrolment")
        CREDS["cust.usman"]["totp_secret"] = secret
        used["cust.usman"] = int(time.time()) // 30
        logout(page)
        login(page, "cust.usman")
        check(A, "Enrolled customer signs in with the new authenticator", page.url.endswith("/me"), page.url)
        logout(page)

        # ============================================================ LOAN OFFICER
        O = "Loan officer"
        print("\n" + O)
        login(page, "officer.amna")
        pending_db = db().execute("SELECT COUNT(*) FROM loans WHERE status='pending'").fetchone()[0]
        shown = page.locator("article.loan").count()
        check(O, "Queue shows every pending application", shown == pending_db, f"{shown} shown, {pending_db} in DB")
        first = page.locator("a.cust").first.inner_text()
        check(O, "Customer names are decrypted for officers", bool(first) and not first.startswith("v1:"), first)
        small = page.locator("article.loan:not(:has(.stepup))").first
        lid = int(re.search(r"#(\d+)", small.locator(".meta").inner_text()).group(1))
        small.locator("button.approve").click()
        loan = db().execute("SELECT * FROM loans WHERE id=?", (lid,)).fetchone()
        pub = db().execute("SELECT signing_pub FROM users WHERE username='officer.amna'").fetchone()[0]
        check(O, "One-click approval of a small loan", loan["status"] == "approved", loan["status"])
        check(O, "Approval is signed and the Ed25519 signature verifies",
              signing.verify(pub, signing.decision_payload(loan), loan["signature"]))
        shot(page, "03_small_loan_approved")
        big = page.locator("article.loan:has(.stepup)").first
        blid = int(re.search(r"#(\d+)", big.locator(".meta").inner_text()).group(1))
        big.locator("input[name=stepup_code]").fill("000000")
        big.locator("button.approve").click()
        st = db().execute("SELECT status FROM loans WHERE id=?", (blid,)).fetchone()[0]
        check(O, "Large loan with wrong step-up code is NOT decided", st == "pending", st)
        big = page.locator(f"article.loan:has-text('Loan #{blid} ')").first
        big.locator("input[name=stepup_code]").fill(code_for("officer.amna"))
        big.locator("button.reject").click()
        st = db().execute("SELECT status FROM loans WHERE id=?", (blid,)).fetchone()[0]
        check(O, "Large loan decided with a fresh step-up code", st == "rejected", st)
        cid = db().execute("SELECT customer_id FROM loans WHERE id=?", (lid,)).fetchone()[0]
        cnic = KR.decrypt_field(db().execute("SELECT national_id_enc FROM customers WHERE id=?", (cid,)).fetchone()[0],
                                f"customers:{cid}:national_id")
        page.goto(f"{BASE}/officer")
        page.fill("form.search input[name=cnic]", cnic)
        page.press("form.search input[name=cnic]", "Enter")
        check(O, "CNIC search (blind index) finds the right customer", page.url.endswith(f"/officer/customer/{cid}"), page.url)
        check(O, "Full record shows the decrypted CNIC", cnic in page.content())
        shot(page, "04_customer_record")
        check(O, "Officer is denied the audit trail (403)", status_of(page, "/audit/log") == 403)
        check(O, "Officer is denied IT administration (403)", status_of(page, "/admin") == 403)
        logout(page)

        # ============================================================ CUSTOMER
        C = "Customer"
        print("\n" + C)
        login(page, "cust.ayesha")
        own = KR.decrypt_field(db().execute("SELECT full_name_enc FROM customers WHERE id=1").fetchone()[0],
                               "customers:1:full_name")
        check(C, "Customer sees their own decrypted record", own in page.content(), own)
        before = db().execute("SELECT COUNT(*) FROM loans WHERE customer_id=1").fetchone()[0]
        page.fill("input[name=amount]", "45000")
        page.select_option("select[name=term_months]", "12")
        page.fill("input[name=purpose]", "Stock for my shop")
        page.click("button.primary")
        after = db().execute("SELECT COUNT(*) FROM loans WHERE customer_id=1").fetchone()[0]
        check(C, "Loan application is saved as pending", after == before + 1)
        check(C, "Confirmation shown after applying", "submitted" in flash(page).lower(), flash(page))
        shot(page, "05_customer_applied")
        page.fill("input[name=amount]", "999")
        page.fill("input[name=purpose]", "too small")
        page.click("button.primary")
        check(C, "Out-of-range amount rejected by the browser or the server",
              db().execute("SELECT COUNT(*) FROM loans WHERE customer_id=1").fetchone()[0] == after)
        check(C, "Customer denied another customer's record (403)", status_of(page, "/customer/3") == 403)
        check(C, "Customer denied the officer queue (403)", status_of(page, "/officer") == 403)
        check(C, "Customer denied the audit trail (403)", status_of(page, "/audit/decisions") == 403)
        shot(page, "06_customer_denied")
        page.goto(f"{BASE}/me")

        # ============================================================ SESSION ATTACKS
        S = "Session & integrity"
        print("\n" + S)
        ck = [c for c in ctx.cookies() if c["name"] == "sv_session"][0]
        check(S, "Session cookie is HttpOnly, Secure and SameSite=Strict",
              ck["httpOnly"] and ck["secure"] and ck["sameSite"] == "Strict", ck)
        stolen = dict(ck)
        other = browser.new_context(ignore_https_errors=True, user_agent="Mozilla/5.0 attacker-machine")
        other.add_cookies([stolen])
        op = other.new_page()
        op.goto(f"{BASE}/me")
        check(S, "Stolen cookie replayed from another browser is refused", "/login" in op.url, op.url)
        other.close()
        page.goto(f"{BASE}/me")
        check(S, "Victim's session revoked after the replay attempt", "/login" in page.url, page.url)
        login(page, "cust.ayesha")
        ck = [c for c in ctx.cookies() if c["name"] == "sv_session"][0]
        v = ck["value"]
        bad = v[:-4] + ("AAAA" if not v.endswith("AAAA") else "BBBB")
        ctx.clear_cookies()
        ctx.add_cookies([{"name": "sv_session", "value": bad, "url": BASE + "/",
                          "httpOnly": True, "secure": True, "sameSite": "Strict"}])
        page.goto(f"{BASE}/me")
        check(S, "Modified cookie signature is rejected with a clear message",
              "/login" in page.url and "could not be verified" in flash(page), flash(page))
        shot(page, "07_cookie_tampered")
        last = [r["action"] for r in db().execute("SELECT action FROM audit_log ORDER BY id DESC LIMIT 6")]
        check(S, "Cookie tampering written to the audit log", "SESSION_COOKIE_TAMPERED" in last, last)
        login(page, "cust.ayesha")
        r = page.request.post(f"{BASE}/me/apply", form={"amount": "10000", "term_months": "6", "purpose": "x"})
        check(S, "POST without CSRF token is rejected (400)", r.status == 400, r.status)
        logout(page)

        # ============================================================ AUDITOR
        U = "Compliance auditor"
        print("\n" + U)
        login(page, "auditor.sara")
        check(U, "All signatures verify on a clean system", "Invalid" not in page.locator("table").inner_text())
        check(U, "Customer CNICs are masked for auditors", "*****-*****" in page.content() and cnic not in page.content())
        f = page.locator("form.reveal").first
        f.locator("input[name=justification]").fill("short")
        f.locator("button").click()
        check(U, "Break-glass without a proper reason is refused", "justification" in flash(page).lower(), flash(page))
        f = page.locator("form.reveal").first
        f.locator("input[name=justification]").fill("SBP inquiry ref 2026-114, loan file review")
        f.locator("button").click()
        check(U, "Break-glass with a reason reveals the full record", "Break-glass access recorded" in page.content())
        shot(page, "08_break_glass")
        page.goto(f"{BASE}/audit/log")
        check(U, "Audit chain reported intact", "Intact" in page.locator(".band").inner_text())
        check(U, "Break-glass reveal appears in the audit trail", "PII_BREAK_GLASS" in page.content())
        with page.expect_download() as dl:
            page.click("a.btn")
        csv_text = Path(dl.value.path()).read_text(encoding="utf-8")
        check(U, "CSV export downloads with hash columns", csv_text.startswith("id,ts,actor") and ",hash" in csv_text.splitlines()[0])
        check(U, "Auditor denied the officer queue (403)", status_of(page, "/officer") == 403)
        logout(page)

        # ============================================================ IT OPS + LOCKOUT
        I = "IT operations"
        print("\n" + I)
        for _ in range(config.LOCKOUT_THRESHOLD):
            login(page, "officer.bilal", password="not-the-password-1", code=False)
        login(page, "officer.bilal", code=False)
        check(I, "Account locks after 5 failures, even the right password is refused", not page.url.endswith("/mfa"), page.url)
        login(page, "itops.hamza")
        row = page.locator("tr:has(button:has-text('Unlock')):has-text('officer.bilal')").first
        check(I, "IT sees the locked account", "Locked" in row.inner_text(), row.inner_text())
        shot(page, "09_itops_locked")
        row.locator("button:has-text('Unlock')").click()
        check(I, "IT can unlock it", "unlocked" in flash(page).lower(), flash(page))
        check(I, "IT denied customer PII (403)", status_of(page, "/officer/customer/1") == 403)
        check(I, "IT denied the decision register (403)", status_of(page, "/audit/decisions") == 403)
        logout(page)
        login(page, "officer.bilal")
        check(I, "Unlocked officer signs in normally", page.url.endswith("/officer"), page.url)
        logout(page)

        # ============================================================ DATABASE TAMPERING
        T = "Tamper detection"
        print("\n" + T)
        r = run(["scripts/attack_tamper_db.py"])
        check(T, "Insider's direct UPDATE/DELETE blocked by triggers", r.stdout.count("PREVENTED") == 3)
        check(T, "Integrity check flags all three tampering types", "TAMPERING DETECTED (3 check(s) failed)" in r.stdout)
        login(page, "auditor.sara")
        check(T, "Auditor sees the tampered loan as INVALID", "Invalid" in page.locator("table").inner_text())
        shot(page, "10_tamper_invalid")
        page.goto(f"{BASE}/audit/log")
        check(T, "Auditor sees the broken hash chain", "Broken" in page.locator(".band").inner_text())
        logout(page)
        run(["scripts/attack_tamper_db.py", "--restore"])
        r = run(["scripts/verify_integrity.py"])
        check(T, "After restore every check passes again", r.returncode == 0 and "ALL CHECKS PASSED" in r.stdout)
        ctx.close()

        # ============================================================ PHISHING CLICK-THROUGH
        H = "Phishing kit"
        print("\n" + H)
        tmp = Path(tempfile.mkdtemp())
        shutil.copytree(ROOT / "phishing", tmp / "phishing")
        (tmp / "results").mkdir()
        with (tmp / "phishing" / "participants.csv").open("w", newline="", encoding="utf-8") as fh:
            w = csv.writer(fh)
            w.writerow(["participant_id", "name", "email", "consent_signed", "consent_date", "token", "reported", "reported_at"])
            w.writerow(["AUTO", "Automated browser test", "auto@securevault.lab", "Y", "", "", "N", ""])
            w.writerow(["NOCONSENT", "No consent", "x@securevault.lab", "N", "", "", "N", ""])
        (tmp / "results" / "phish_base_url.txt").write_text("http://127.0.0.1:8092")
        g = subprocess.run([PY, "phishing/generate_links.py", "--base", "http://127.0.0.1:8092"], cwd=tmp,
                           capture_output=True, text=True)
        check(H, "Links created only for consenting participants", "NOCONSENT: SKIPPED" in g.stdout, g.stdout)
        subprocess.run([PY, "phishing/make_emails.py"], cwd=tmp, capture_output=True)
        check(H, "Ready-to-send email draft generated", (tmp / "results" / "outbox" / "AUTO.eml").exists())
        ps = subprocess.Popen([PY, "phishing/phish_server.py", "--port", "8092"], cwd=tmp,
                              stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
        time.sleep(3)
        try:
            pc = browser.new_context(viewport={"width": 1100, "height": 760})
            pg = pc.new_page()
            pg.goto((tmp / "results" / "outbox" / "AUTO.html").as_uri())
            shot(pg, "11_phish_email")
            pg.click("text=Re-register my device")
            check(H, "Email button opens the look-alike landing page", "Re-register your device" in pg.content())
            shot(pg, "12_phish_landing")
            pg.fill("label:has-text('Username') input", "auto.tester")
            pg.fill("input[type=password]", "SECRET-SHOULD-NEVER-BE-SENT-123")
            with pg.expect_request(lambda rq: rq.method == "POST") as rq:
                pg.click("button")
            body = rq.value.post_data or ""
            check(H, "Typed password is never sent by the browser", "SECRET-SHOULD-NEVER" not in body, body)
            check(H, "Submit lands on the debrief (red flags) page", "training exercise" in pg.content())
            shot(pg, "13_phish_debrief")
            ev = [json.loads(x) for x in (tmp / "results" / "phishing_events.jsonl").read_text().splitlines()]
            check(H, "Server logged the click and the submit", [e["event"] for e in ev] == ["clicked", "submitted"], ev)
            check(H, "Event log holds no password, IP or browser data",
                  all(set(e) == {"token", "event", "ts"} for e in ev))
            r = pg.goto("http://127.0.0.1:8092/t/forged-token")
            check(H, "Unknown or forged link returns 404", r.status == 404)
            pc.close()
        finally:
            ps.terminate()
            shutil.rmtree(tmp, ignore_errors=True)
        browser.close()
except Exception as exc:
    check("Runner", "Test run completed without crashing", False, f"{exc!r} {traceback.format_exc()[-300:]}")
finally:
    server.terminate()

# ---------------------------------------------------------------- headless checks
N = "Network & email"
print("\n" + N)
r = run(["network/make_lab_pcap.py"])
r = run(["network/arp_guard.py", "--pcap", "results/lab_capture.pcap", "--no-color"])
check(N, "ARP spoof of server and gateway raised as CRITICAL", r.stdout.count("CRITICAL") >= 2)
check(N, "Single benign MAC change stays INFO (no false alarm)", "192.168.56.30" in r.stdout and
      "CRITICAL" not in [ln for ln in r.stdout.splitlines() if "192.168.56.30" in ln][0])
r = run(["network/sniff_inspect.py", "results/lab_capture.pcap"])
check(N, "Sniffer reads the password on plain HTTP", "captured password" in r.stdout)
check(N, "Sniffer gets only ciphertext on HTTPS", "no readable fields" in r.stdout)
r = run(["phishing/header_check.py", "phishing/sample_exercise_email.eml"])
check(N, "Forged email classified as PHISHING", "PHISHING" in r.stdout)
r = run(["-m", "pytest", "-q", "-p", "no:cacheprovider", "tests"])
m = re.search(r"(\d+) passed", r.stdout)
check(N, "Unit/integration test suite passes", r.returncode == 0, r.stdout[-200:])

passed = sum(r["pass"] for r in results)
summary = {"passed": passed, "failed": len(results) - passed, "total": len(results),
           "unit_tests_passed": int(m.group(1)) if m else 0,
           "run_at": time.strftime("%Y-%m-%d %H:%M"), "results": results}
OUT.write_text(json.dumps(summary, indent=2))
print(f"\nE2E: {passed}/{len(results)} checks passed. Saved {OUT}")
sys.exit(0 if passed == len(results) else 1)
