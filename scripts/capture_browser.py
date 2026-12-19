"""Browser screenshots of every role and attack case (Microsoft Edge via Playwright).

    python scripts/capture_browser.py clean       # normal operation + access-control + cookie tamper
    python scripts/capture_browser.py tampered    # after scripts/attack_tamper_db.py
    python scripts/capture_browser.py phishing    # landing preview + debrief (phish_server on :8081)

Needs the app running:  python run.py
"""
import json
import sys
import time
from pathlib import Path

import pyotp
from playwright.sync_api import sync_playwright

ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(ROOT))
from app import config  # noqa: E402

BASE = f"https://127.0.0.1:{config.HTTPS_PORT}"
SS = ROOT / "screenshots"
CREDS = json.loads((config.INSTANCE_DIR / "demo_credentials.json").read_text())
STEPS_FILE = ROOT / "results" / "totp_used_steps.json"   # shared across phases (server rejects replayed codes)
_used_step: dict[str, int] = json.loads(STEPS_FILE.read_text()) if STEPS_FILE.exists() else {}


def code_for(user):
    """Fresh TOTP code. The server rejects a code from a 30 s step it has already
    accepted (replay protection), so wait for the next step when needed."""
    import sqlite3
    con = sqlite3.connect(config.DB_PATH)
    last = con.execute("SELECT last_totp_step FROM users WHERE username=?", (user,)).fetchone()[0]
    con.close()
    last = max(last, _used_step.get(user, -1))
    while int(time.time()) // 30 <= last:
        time.sleep(30 - time.time() % 30 + 0.5)
    _used_step[user] = int(time.time()) // 30
    STEPS_FILE.write_text(json.dumps(_used_step))
    return pyotp.TOTP(CREDS[user]["totp_secret"]).now()


def shot(page, name, full=True):
    page.wait_for_timeout(250)
    page.screenshot(path=str(SS / f"{name}.png"), full_page=full)
    print("  saved", name)


def login(page, user, password=None, mfa=True):
    page.goto(f"{BASE}/login")
    page.fill("input[name=username]", user)
    page.fill("input[name=password]", password or CREDS[user]["password"])
    page.click("button.primary")
    if mfa and CREDS[user]["totp_secret"]:
        page.fill("input[name=code]", code_for(user))
        page.click("button.primary")


def logout(page):
    page.goto(f"{BASE}/")
    if page.locator("button.link").count():
        page.click("button.link")


def clean(p):
    ctx = p.new_context(ignore_https_errors=True, viewport={"width": 1366, "height": 800})
    page = ctx.new_page()
    # --- authentication
    page.goto(f"{BASE}/login")
    shot(page, "web_01_login", full=False)
    login(page, "officer.amna", password="wrong-password-guess", mfa=False)
    shot(page, "web_02_login_failed_generic", full=False)
    page.goto(f"{BASE}/login")
    page.fill("input[name=username]", "officer.amna")
    page.fill("input[name=password]", CREDS["officer.amna"]["password"])
    page.click("button.primary")
    shot(page, "web_03_mfa_prompt", full=False)
    page.fill("input[name=code]", code_for("officer.amna"))
    page.click("button.primary")
    # --- loan officer
    shot(page, "web_04_officer_queue")
    small = page.locator("article.loan:not(:has(.stepup))").first
    if small.count():
        small.locator("button.approve").click()
        shot(page, "web_05_officer_decision_signed", full=False)
    big = page.locator("article.loan:has(.stepup)").first
    if big.count():
        big.locator("input[name=stepup_code]").fill("000000")
        big.locator("button.approve").click()
        shot(page, "web_06_stepup_required", full=False)
    page.click("a.cust >> nth=0")
    shot(page, "web_07_officer_customer_record")
    page.goto(f"{BASE}/audit/log")
    shot(page, "web_08_officer_denied_audit_log", full=False)
    logout(page)
    # --- customer
    login(page, "cust.ayesha")
    shot(page, "web_09_customer_home")
    page.goto(f"{BASE}/customer/3")
    shot(page, "web_10_customer_denied_other_record", full=False)
    page.goto(f"{BASE}/officer")
    shot(page, "web_11_customer_denied_officer_page", full=False)
    # --- modified cookie, in the browser
    page.goto(f"{BASE}/me")
    ck = [c for c in ctx.cookies() if c["name"] == "sv_session"][0]
    ck["value"] = ck["value"][:-3] + ("AAA" if not ck["value"].endswith("AAA") else "BBB")
    ctx.add_cookies([ck])
    page.goto(f"{BASE}/me")
    shot(page, "web_12_cookie_tampered_rejected", full=False)
    # --- first-login MFA enrolment
    login(page, "cust.usman", mfa=False)
    shot(page, "web_13_mfa_enrolment", full=False)
    ctx.clear_cookies()
    # --- lockout: 5 bad passwords against officer.bilal
    for _ in range(config.LOCKOUT_THRESHOLD):
        login(page, "officer.bilal", password="not-the-password-1", mfa=False)
    login(page, "officer.bilal", mfa=False)
    shot(page, "web_14_locked_even_with_right_password", full=False)
    # --- IT ops
    login(page, "itops.hamza")
    shot(page, "web_15_itops_users_health")
    page.goto(f"{BASE}/officer/customer/3")
    shot(page, "web_16_itops_denied_pii", full=False)
    page.goto(f"{BASE}/admin")
    page.locator("tr:has-text('officer.bilal') button:has-text('Unlock')").click()
    logout(page)
    # --- auditor
    login(page, "auditor.sara")
    shot(page, "web_17_auditor_decisions_verified")
    page.locator("form.reveal").first.locator("input[name=justification]").fill("SBP inquiry ref 2026-114, loan file review")
    page.locator("form.reveal").first.locator("button").click()
    shot(page, "web_18_auditor_break_glass", full=False)
    page.goto(f"{BASE}/audit/log")
    shot(page, "web_19_audit_log_chain_intact")
    page.goto(f"{BASE}/officer")
    shot(page, "web_20_auditor_denied_officer_queue", full=False)
    ctx.close()


def tampered(p):
    ctx = p.new_context(ignore_https_errors=True, viewport={"width": 1366, "height": 800})
    page = ctx.new_page()
    login(page, "auditor.sara")
    shot(page, "web_21_TAMPER_decisions_signature_invalid")
    page.goto(f"{BASE}/audit/log")
    shot(page, "web_22_TAMPER_audit_chain_broken", full=False)
    logout(page)
    login(page, "officer.amna")
    page.goto(f"{BASE}/officer/customer/3")
    shot(page, "web_23_TAMPER_customer_integrity_failure", full=False)
    logout(page)
    login(page, "itops.hamza")
    shot(page, "web_24_TAMPER_itops_chain_broken", full=False)
    ctx.close()


def phishing(p):
    ctx = p.new_context(viewport={"width": 1100, "height": 760})
    page = ctx.new_page()
    page.goto((ROOT / "phishing" / "email_template.html").as_uri())
    shot(page, "phish_01_email_as_received", full=False)
    page.goto("http://127.0.0.1:8081/preview")
    shot(page, "phish_02_landing_page", full=False)
    page.click("button")
    shot(page, "phish_03_debrief_redflags")
    ctx.close()


if __name__ == "__main__":
    SS.mkdir(exist_ok=True)
    phase = sys.argv[1] if len(sys.argv) > 1 else "clean"
    with sync_playwright() as p:
        browser = p.chromium.launch(channel="msedge")
        globals()[phase](browser)
        browser.close()
