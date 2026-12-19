"""Demo data: staff accounts, customers (encrypted), loans (some signed decisions).

Used by scripts/setup.py and by the test suite. All names, CNICs and phone
numbers are randomly generated and fictitious.
"""
from __future__ import annotations

import json
import random
import secrets
from datetime import datetime, timedelta, timezone

import pyotp
from cryptography.hazmat.primitives import serialization
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey

from . import audit, auth, signing
from .crypto_utils import KeyRing, fingerprint

FIRST = ["Ayesha", "Usman", "Fatima", "Hamza", "Zainab", "Bilal", "Hira", "Ahmed", "Mahnoor", "Ali",
         "Sana", "Omar", "Iqra", "Hassan", "Maryam", "Saad", "Noor", "Fahad", "Areeba", "Talha",
         "Khadija", "Danish", "Rabia", "Imran"]
LAST = ["Khan", "Malik", "Qureshi", "Siddiqui", "Butt", "Chaudhry", "Raza", "Sheikh", "Abbasi",
        "Mirza", "Hussain", "Javed"]
PURPOSES = ["Stock for grocery shop", "Motorbike for delivery work", "Sewing machines", "School fees",
            "Solar panel for home", "Tailoring shop rent", "Poultry farm feed", "Mobile repair tools",
            "Medical bills", "Rickshaw repair", "Embroidery materials", "Laptop for freelancing"]
WORDS = ["cedar", "monsoon", "lantern", "harbor", "saffron", "granite", "orchid", "falcon", "meadow",
         "copper", "violet", "summit", "willow", "ember", "glacier", "pepper", "quartz", "tundra"]

STAFF = [
    ("officer.amna", "Amna Riaz", "loan_officer"),
    ("officer.bilal", "Bilal Ahmed", "loan_officer"),
    ("auditor.sara", "Sara Iqbal", "auditor"),
    ("itops.hamza", "Hamza Tariq", "it_admin"),
]


def passphrase(rng: random.Random) -> str:
    return "-".join(rng.choice(WORDS) for _ in range(3)) + "-" + str(rng.randint(10, 99))


def _now(offset_days: float = 0.0) -> str:
    return (datetime.now(timezone.utc) - timedelta(days=offset_days)).isoformat(timespec="seconds")


def seed(con, kr: KeyRing, n_customers: int = 24, rng_seed: int | None = None) -> dict:
    """Populate the DB. Returns demo credentials {username: {password, totp_secret, role}}."""
    rng = random.Random(rng_seed if rng_seed is not None else secrets.randbits(64))
    creds: dict[str, dict] = {}
    audit.append(con, kr, "system", "-", "SYSTEM_INIT", "database", details={"customers": n_customers})

    # ---- customers (all PII encrypted, CNIC also blind-indexed)
    customers = []
    for i in range(1, n_customers + 1):
        name = f"{rng.choice(FIRST)} {rng.choice(LAST)}"
        cnic = f"{rng.choice(['35202','61101','37405','42101','17301'])}-{rng.randint(1000000, 9999999)}-{rng.randint(1, 9)}"
        phone = f"03{rng.randint(0, 4)}{rng.randint(0, 9)}-{rng.randint(1000000, 9999999)}"
        income = rng.choice(range(35_000, 260_000, 5_000))
        late_rate = rng.choice([0, 0, 0.1, 0.3])
        history = [{"month": f"2026-{m:02d}", "status": "late" if rng.random() < late_rate else "on-time"}
                   for m in range(6, 12)]
        enc = lambda field, value, cid=i: kr.encrypt_field(value, f"customers:{cid}:{field}")  # noqa: E731
        con.execute(
            "INSERT INTO customers (id, full_name_enc, national_id_enc, national_id_bidx, phone_enc,"
            " monthly_income_enc, repayment_history_enc, created_at) VALUES (?,?,?,?,?,?,?,?)",
            (i, enc("full_name", name), enc("national_id", cnic), kr.blind_index(cnic), enc("phone", phone),
             enc("monthly_income", str(income)), enc("repayment_history", json.dumps(history)), _now(60)))
        customers.append({"id": i, "name": name, "cnic": cnic, "income": income})

    # ---- users
    def add_user(username, display, role, customer_id=None, enroll=True):
        pw = passphrase(rng)
        secret = pyotp.random_base32() if enroll else None
        cur = con.execute(
            "INSERT INTO users (username, display_name, role, pw_hash, totp_enabled, customer_id, created_at)"
            " VALUES (?,?,?,?,?,?,?)",
            (username, display, role, auth.hash_password(pw), 1 if enroll else 0, customer_id, _now(30)))
        uid = cur.lastrowid
        if secret:
            con.execute("UPDATE users SET totp_secret_enc=? WHERE id=?",
                        (kr.encrypt_field(secret, f"users:{uid}:totp"), uid))
        if role == "loan_officer":
            priv = Ed25519PrivateKey.generate()
            pub = priv.public_key().public_bytes(serialization.Encoding.Raw, serialization.PublicFormat.Raw)
            con.execute("UPDATE users SET signing_pub=?, signing_priv_enc=? WHERE id=?",
                        (pub, kr.wrap_signing_key(priv, username), uid))
        creds[username] = {"password": pw, "totp_secret": secret, "role": role, "display": display}
        audit.append(con, kr, "system", "-", "USER_CREATED", f"user:{username}", details={"role": role})
        return uid

    for username, display, role in STAFF:
        add_user(username, display, role)
    # Customer accounts never store the name in plaintext: the users table is not
    # encrypted, so the display label is a reference, and the real name stays in
    # the AES-GCM encrypted customers row.
    add_user("cust.ayesha", "Customer #1", "customer", customer_id=1)
    add_user("cust.usman", "Customer #2", "customer", customer_id=2, enroll=False)  # shows first-login MFA enrolment

    # ---- loans: pending queue + signed historical decisions
    officers = {u: con.execute("SELECT * FROM users WHERE username=?", (u,)).fetchone()
                for u in ("officer.amna", "officer.bilal")}
    lid = 0
    for c in customers:
        for _ in range(rng.choice([1, 1, 2])):
            lid += 1
            amount = rng.choice(range(20_000, 600_000, 5_000))
            term = rng.choice([6, 12, 18, 24])
            created = _now(rng.uniform(1, 20))
            con.execute("INSERT INTO loans (id, customer_id, amount, term_months, purpose, created_at)"
                        " VALUES (?,?,?,?,?,?)", (lid, c["id"], amount, term, rng.choice(PURPOSES), created))
            if rng.random() < 0.55:                                    # decided -> sign it
                officer = officers[rng.choice(list(officers))]
                instalment_ratio = amount / term / c["income"]
                decision = "approved" if instalment_ratio < 0.4 else "rejected"
                reason = ("Income supports instalment; clean repayment history" if decision == "approved"
                          else "Instalment too high relative to income")
                decided_at = _now(rng.uniform(0.2, 0.9))
                payload = {"loan_id": lid, "customer_id": c["id"], "amount": amount, "term_months": term,
                           "decision": decision, "decision_reason": reason,
                           "decided_by": officer["username"], "decided_at": decided_at}
                priv = kr.unwrap_signing_key(officer["signing_priv_enc"], officer["username"])
                con.execute("UPDATE loans SET status=?, decision_reason=?, decided_by=?, decided_at=?,"
                            " signature=?, signer_fpr=? WHERE id=?",
                            (decision, reason, officer["username"], decided_at, signing.sign(priv, payload),
                             fingerprint(officer["signing_pub"]), lid))
                audit.append(con, kr, officer["username"], "loan_officer", "LOAN_DECISION", f"loan:{lid}",
                             details={"decision": decision, "amount": amount})
    con.commit()
    return creds
