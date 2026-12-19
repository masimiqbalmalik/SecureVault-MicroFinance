"""Integrity check for compliance and IT ops (schedule it nightly).

    python scripts/verify_integrity.py

Checks: (1) the HMAC hash chain of the audit log, (2) the Ed25519 signature on
every decided loan, (3) that every encrypted customer field still authenticates.
Exit code 0 = all good, 2 = tampering detected (hook it to an alert).
"""
import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent.parent))

from app import audit, config, signing  # noqa: E402
from app import db as dbm  # noqa: E402
from app.crypto_utils import IntegrityError, KeyRing, fingerprint  # noqa: E402

kr = KeyRing(config.KEYS_DIR)
con = dbm.connect(config.DB_PATH)
problems = 0

res = audit.verify_chain(con, kr)
if res["ok"]:
    print(f"[OK]   Audit chain: {res['checked']} entries, head {res['head'][:24]}...")
else:
    problems += 1
    print(f"[FAIL] Audit chain broken at entry #{res['first_bad_id']}: {res['reason']}")

bad_sigs = []
loans = con.execute("SELECT * FROM loans WHERE status!='pending'").fetchall()
for loan in loans:
    signer = con.execute("SELECT signing_pub FROM users WHERE username=?", (loan["decided_by"],)).fetchone()
    ok = (signer is not None and fingerprint(signer["signing_pub"]) == loan["signer_fpr"]
          and signing.verify(signer["signing_pub"], signing.decision_payload(loan), loan["signature"]))
    if not ok:
        bad_sigs.append(loan["id"])
if bad_sigs:
    problems += 1
    print(f"[FAIL] Loan signatures: {len(bad_sigs)} of {len(loans)} INVALID -> loans {bad_sigs}")
else:
    print(f"[OK]   Loan signatures: {len(loans)} of {len(loans)} decisions verified (Ed25519)")

bad_fields = []
cols = ("full_name", "national_id", "phone", "monthly_income", "repayment_history")
rows = con.execute("SELECT * FROM customers").fetchall()
for r in rows:
    for col in cols:
        try:
            kr.decrypt_field(r[f"{col}_enc"], f"customers:{r['id']}:{col}")
        except IntegrityError:
            bad_fields.append(f"customer {r['id']}.{col}")
if bad_fields:
    problems += 1
    print(f"[FAIL] Encrypted fields: {len(bad_fields)} failed authentication -> {bad_fields}")
else:
    print(f"[OK]   Encrypted fields: {len(rows) * len(cols)} AES-GCM fields authenticated")

print("\nRESULT:", "ALL CHECKS PASSED" if not problems else f"TAMPERING DETECTED ({problems} check(s) failed)")
sys.exit(2 if problems else 0)
