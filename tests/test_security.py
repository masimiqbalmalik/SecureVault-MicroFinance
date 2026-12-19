"""End-to-end security tests. Run:  python -m pytest -v tests
Each test maps to a requirement in the project brief (see the docstrings)."""
import json
import sqlite3
import sys
import time
from datetime import datetime, timedelta, timezone
from pathlib import Path

import pyotp
import pytest

sys.path.insert(0, str(Path(__file__).resolve().parent.parent))

from app import audit, auth, config, create_app, signing  # noqa: E402
from app import db as dbm  # noqa: E402
from app.crypto_utils import IntegrityError, KeyRing  # noqa: E402
from app.seed import seed  # noqa: E402
from app.web import _rate  # noqa: E402

UA = {"User-Agent": "pytest-browser"}


@pytest.fixture()
def env(tmp_path):
    keys = tmp_path / "keys"
    kr = KeyRing.generate(keys)
    db_path = tmp_path / "t.db"
    con = dbm.connect(db_path)
    dbm.init_db(con)
    creds = seed(con, kr, n_customers=6, rng_seed=7)
    con.close()
    _rate.clear()
    app = create_app({"DB_PATH": db_path, "KEYS_DIR": keys, "USE_TLS": False, "TESTING": True})
    return {"app": app, "kr": kr, "db": db_path, "creds": creds}


def csrf(client):
    client.get("/login", headers=UA)
    with client.session_transaction() as s:
        return s["_csrf"]


def fresh_code(secret):
    """Next TOTP code that has not been used yet (replay protection is per 30 s step)."""
    return pyotp.TOTP(secret).now()


def login(env, username, with_mfa=True, client=None):
    client = client or env["app"].test_client()
    c = env["creds"][username]
    r = client.post("/login", data={"_csrf": csrf(client), "username": username, "password": c["password"]},
                    headers=UA)
    if with_mfa and c["totp_secret"]:
        with client.session_transaction() as s:
            tok = s["_csrf"]
        r = client.post("/mfa", data={"_csrf": tok, "code": fresh_code(c["totp_secret"])}, headers=UA)
    return client, r


def db(env):
    con = sqlite3.connect(env["db"])
    con.row_factory = sqlite3.Row
    return con


def last_actions(env, n=5):
    return [r["action"] for r in db(env).execute("SELECT action FROM audit_log ORDER BY id DESC LIMIT ?", (n,))]


# ----------------------------------------------------------------- 1. Authentication
def test_passwords_stored_as_argon2id(env):
    row = db(env).execute("SELECT pw_hash FROM users WHERE username='officer.amna'").fetchone()
    assert row["pw_hash"].startswith("$argon2id$v=19$m=19456,t=2,p=1$")
    assert env["creds"]["officer.amna"]["password"] not in row["pw_hash"]


def test_same_password_gives_different_hashes():
    assert auth.hash_password("correct horse battery") != auth.hash_password("correct horse battery")


def test_password_policy_rejects_weak():
    assert auth.policy_errors("pakistan123")
    assert auth.policy_errors("short")
    assert not auth.policy_errors("monsoon-granite-orchid-68")


def test_password_alone_is_not_enough(env):
    """Adverse condition: password cracked/phished. Attacker still cannot reach data."""
    client, r = login(env, "officer.amna", with_mfa=False)
    assert r.headers["Location"].endswith("/mfa")
    assert client.get("/officer", headers=UA).status_code == 302          # bounced to login


def test_full_login_with_totp(env):
    client, r = login(env, "officer.amna")
    assert client.get("/officer", headers=UA).status_code == 200
    assert "LOGIN_SUCCESS" in last_actions(env, 3)


def test_totp_replay_rejected(env):
    secret = env["creds"]["auditor.sara"]["totp_secret"]
    user = db(env).execute("SELECT last_totp_step FROM users WHERE username='auditor.sara'").fetchone()
    code = pyotp.TOTP(secret).now()
    ok, step = auth.verify_totp(secret, code, user["last_totp_step"])
    assert ok
    ok2, _ = auth.verify_totp(secret, code, step)       # same code again
    assert not ok2


def test_lockout_after_five_failures(env):
    client = env["app"].test_client()
    for _ in range(config.LOCKOUT_THRESHOLD):
        client.post("/login", data={"_csrf": csrf(client), "username": "officer.bilal", "password": "wrong-guess-123"},
                    headers=UA)
    # even the right password is refused while locked
    r = client.post("/login", data={"_csrf": csrf(client), "username": "officer.bilal",
                                    "password": env["creds"]["officer.bilal"]["password"]}, headers=UA)
    assert r.status_code == 401
    assert "LOGIN_BLOCKED_LOCKED" in last_actions(env, 2)


def test_unknown_user_same_message(env):
    client = env["app"].test_client()
    r1 = client.post("/login", data={"_csrf": csrf(client), "username": "nobody", "password": "x" * 12}, headers=UA)
    r2 = client.post("/login", data={"_csrf": csrf(client), "username": "officer.amna", "password": "x" * 12},
                     headers=UA)
    assert r1.status_code == r2.status_code == 401
    assert b"Invalid username or password" in r1.data and b"Invalid username or password" in r2.data


def test_first_login_forces_mfa_enrolment(env):
    client, r = login(env, "cust.usman", with_mfa=False)
    assert r.headers["Location"].endswith("/mfa/enroll")
    assert client.get("/me", headers=UA).status_code == 302


# ----------------------------------------------------------------- 2. Data protection
def test_pii_encrypted_at_rest(env):
    row = db(env).execute("SELECT * FROM customers WHERE id=1").fetchone()
    for col in ("full_name_enc", "national_id_enc", "phone_enc", "monthly_income_enc"):
        assert row[col].startswith("v1:")
    name = env["kr"].decrypt_field(row["full_name_enc"], "customers:1:full_name")
    assert name.encode() not in Path(env["db"]).read_bytes()


def test_ciphertext_tamper_detected(env):
    row = db(env).execute("SELECT national_id_enc FROM customers WHERE id=1").fetchone()
    token = row["national_id_enc"]
    flipped = token[:-6] + ("A" if token[-6] != "A" else "B") + token[-5:]
    with pytest.raises(IntegrityError):
        env["kr"].decrypt_field(flipped, "customers:1:national_id")


def test_ciphertext_swapped_between_customers_detected(env):
    row = db(env).execute("SELECT national_id_enc FROM customers WHERE id=2").fetchone()
    with pytest.raises(IntegrityError):                   # AAD binds ciphertext to customer 2
        env["kr"].decrypt_field(row["national_id_enc"], "customers:1:national_id")


# ----------------------------------------------------------------- 3. Integrity & sessions
def test_modified_cookie_is_rejected_and_logged(env):
    client, _ = login(env, "cust.ayesha")
    assert client.get("/me", headers=UA).status_code == 200
    cookie = client.get_cookie("sv_session")
    payload, ts, sig = cookie.value.rsplit(".", 2)
    client.set_cookie("sv_session", f"{payload}.{ts}.{sig[:-2]}AA")     # attacker edits signature/payload
    r = client.get("/me", headers=UA)
    assert r.status_code == 302                                         # treated as logged out
    assert "SESSION_COOKIE_TAMPERED" in last_actions(env, 3)


def test_stolen_cookie_other_browser_rejected(env):
    client, _ = login(env, "cust.ayesha")
    r = client.get("/me", headers={"User-Agent": "attacker-browser"})
    assert r.status_code == 302
    assert "SESSION_BINDING_MISMATCH" in last_actions(env, 3)


def test_idle_timeout(env):
    client, _ = login(env, "cust.ayesha")
    old = (datetime.now(timezone.utc) - config.SESSION_IDLE - timedelta(minutes=1)).isoformat()
    con = db(env)
    con.execute("UPDATE sessions SET last_seen=?", (old,))
    con.commit()
    assert client.get("/me", headers=UA).status_code == 302


def test_csrf_required(env):
    client, _ = login(env, "cust.ayesha")
    r = client.post("/me/apply", data={"amount": 10000, "term_months": 6, "purpose": "x"}, headers=UA)
    assert r.status_code == 400


def test_decision_signature_detects_db_tampering(env):
    con = db(env)
    loan = con.execute("SELECT * FROM loans WHERE status!='pending' LIMIT 1").fetchone()
    pub = con.execute("SELECT signing_pub FROM users WHERE username=?", (loan["decided_by"],)).fetchone()[0]
    assert signing.verify(pub, signing.decision_payload(loan), loan["signature"])
    tampered = dict(loan)
    tampered["amount"] = loan["amount"] * 10
    assert not signing.verify(pub, signing.decision_payload(tampered), loan["signature"])


def test_decided_loan_update_blocked_by_trigger(env):
    con = db(env)
    with pytest.raises(sqlite3.IntegrityError):
        con.execute("UPDATE loans SET amount=1 WHERE status!='pending'")


def test_audit_chain_detects_edit_and_delete(env):
    con = dbm.connect(env["db"])
    assert audit.verify_chain(con, env["kr"])["ok"]
    with pytest.raises(sqlite3.IntegrityError):             # prevention
        con.execute("UPDATE audit_log SET actor='ghost' WHERE id=3")
    con.execute("DROP TRIGGER audit_no_update")              # insider bypasses prevention...
    con.execute("UPDATE audit_log SET actor='ghost' WHERE id=3")
    con.commit()
    res = audit.verify_chain(con, env["kr"])                 # ...detection still catches it
    assert not res["ok"] and res["first_bad_id"] == 3


def test_audit_chain_detects_deleted_row(env):
    con = dbm.connect(env["db"])
    con.execute("DROP TRIGGER audit_no_delete")
    con.execute("DELETE FROM audit_log WHERE id=4")
    con.commit()
    res = audit.verify_chain(con, env["kr"])
    assert not res["ok"] and res["first_bad_id"] == 4


# ----------------------------------------------------------------- 4. Access control
@pytest.mark.parametrize("user,path,expected", [
    ("cust.ayesha", "/officer", 403),
    ("cust.ayesha", "/audit/log", 403),
    ("cust.ayesha", "/customer/3", 403),          # another customer's record
    ("cust.ayesha", "/me", 200),
    ("officer.amna", "/audit/log", 403),          # officers cannot read the audit trail
    ("officer.amna", "/officer/customer/3", 200),
    ("auditor.sara", "/officer/customer/3", 403), # auditors get masked data only
    ("auditor.sara", "/audit/decisions", 200),
    ("auditor.sara", "/audit/log", 200),
    ("itops.hamza", "/officer/customer/3", 403),  # IT has no PII access
    ("itops.hamza", "/admin", 200),
])
def test_rbac_matrix(env, user, path, expected):
    client, _ = login(env, user)
    assert client.get(path, headers=UA).status_code == expected


def test_auditor_sees_masked_pii(env):
    client, _ = login(env, "auditor.sara")
    html = client.get("/audit/decisions", headers=UA).data.decode()
    row = db(env).execute("SELECT national_id_enc, id FROM customers WHERE id IN "
                          "(SELECT customer_id FROM loans WHERE status!='pending') LIMIT 1").fetchone()
    cnic = env["kr"].decrypt_field(row["national_id_enc"], f"customers:{row['id']}:national_id")
    assert cnic not in html and "*****-*****" in html


def test_break_glass_requires_justification_and_is_logged(env):
    client, _ = login(env, "auditor.sara")
    with client.session_transaction() as s:
        tok = s["_csrf"]
    r = client.post("/audit/customer/1/reveal", data={"_csrf": tok, "justification": "short"}, headers=UA)
    assert r.status_code == 302
    r = client.post("/audit/customer/1/reveal",
                    data={"_csrf": tok, "justification": "SBP inquiry ref 2026-114 for loan review"}, headers=UA)
    assert r.status_code == 200 and "PII_BREAK_GLASS" in last_actions(env, 2)


def test_step_up_required_for_large_loans(env):
    con = db(env)
    con.execute("INSERT INTO loans (customer_id, amount, term_months, purpose, created_at) VALUES "
                "(1, 400000, 12, 'test', '2026-12-01T00:00:00+00:00')")
    con.commit()
    lid = con.execute("SELECT max(id) FROM loans").fetchone()[0]
    client, _ = login(env, "officer.amna")
    with client.session_transaction() as s:
        tok = s["_csrf"]
    client.post(f"/officer/loan/{lid}/decide", data={"_csrf": tok, "decision": "approved", "reason": "ok"},
                headers=UA)
    assert db(env).execute("SELECT status FROM loans WHERE id=?", (lid,)).fetchone()[0] == "pending"
    assert "STEP_UP_FAILED" in last_actions(env, 2)


def test_officer_decision_is_signed_and_verifiable(env):
    con = db(env)
    lid = con.execute("SELECT id FROM loans WHERE status='pending' AND amount<=250000 LIMIT 1").fetchone()
    if lid is None:
        con.execute("INSERT INTO loans (customer_id, amount, term_months, purpose, created_at) VALUES "
                    "(1, 50000, 12, 'test', '2026-12-01T00:00:00+00:00')")
        con.commit()
        lid = con.execute("SELECT max(id) FROM loans").fetchone()
    lid = lid[0]
    client, _ = login(env, "officer.amna")
    with client.session_transaction() as s:
        tok = s["_csrf"]
    client.post(f"/officer/loan/{lid}/decide",
                data={"_csrf": tok, "decision": "approved", "reason": "Income supports instalment"}, headers=UA)
    loan = db(env).execute("SELECT * FROM loans WHERE id=?", (lid,)).fetchone()
    pub = db(env).execute("SELECT signing_pub FROM users WHERE username='officer.amna'").fetchone()[0]
    assert loan["status"] == "approved"
    assert signing.verify(pub, signing.decision_payload(loan), loan["signature"])


def test_security_headers(env):
    r = env["app"].test_client().get("/login", headers=UA)
    assert "frame-ancestors 'none'" in r.headers["Content-Security-Policy"]
    assert r.headers["X-Frame-Options"] == "DENY"
