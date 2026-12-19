"""Adverse condition 2: an insider with direct database access edits records.

    python scripts/attack_tamper_db.py            # back up, tamper, detect
    python scripts/attack_tamper_db.py --restore  # put the clean database back

Shows the two layers working together:
  PREVENT  SQLite triggers refuse edits to decided loans and the audit log.
  DETECT   The insider drops the triggers and edits anyway. Ed25519 signatures,
           the HMAC audit chain and AES-GCM tags expose every change.
"""
import shutil
import sqlite3
import subprocess
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(ROOT))
from app import config  # noqa: E402

BACKUP = config.INSTANCE_DIR / "securevault.clean.db"

if "--restore" in sys.argv:
    shutil.copy2(BACKUP, config.DB_PATH)
    print(f"Restored clean database from {BACKUP.name}")
    sys.exit(0)

shutil.copy2(config.DB_PATH, BACKUP)
print(f"Backed up clean database to {BACKUP.name}\n")
con = sqlite3.connect(config.DB_PATH)

loan = con.execute("SELECT id, amount, status, decided_by FROM loans WHERE status='rejected' LIMIT 1").fetchone() \
    or con.execute("SELECT id, amount, status, decided_by FROM loans WHERE status!='pending' LIMIT 1").fetchone()
print(f"Target: loan #{loan[0]}  amount PKR {loan[1]:,}  status={loan[2]}  signed by {loan[3]}")

print("\n--- Step 1: insider tries a normal UPDATE ---")
for sql in (f"UPDATE loans SET status='approved', amount=amount*4 WHERE id={loan[0]}",
            "UPDATE audit_log SET actor='officer.bilal' WHERE id=5",
            "DELETE FROM audit_log WHERE id=6"):
    try:
        con.execute(sql)
    except sqlite3.DatabaseError as e:
        print(f"PREVENTED  {sql[:55]:<55} -> {e}")

print("\n--- Step 2: insider has DB-admin rights, drops the triggers and edits anyway ---")
con.executescript("DROP TRIGGER loans_decided_immutable; DROP TRIGGER audit_no_update; DROP TRIGGER audit_no_delete;")
con.execute(f"UPDATE loans SET status='approved', amount=amount*4 WHERE id={loan[0]}")
con.execute("UPDATE audit_log SET actor='officer.bilal' WHERE id=5")
other = con.execute("SELECT national_id_enc FROM customers WHERE id=2").fetchone()[0]
con.execute("UPDATE customers SET national_id_enc=? WHERE id=3", (other,))   # swap a CNIC between customers
con.commit()
print(f"EDITED     loan #{loan[0]} -> approved, amount x4")
print("EDITED     audit entry #5 -> actor changed (cover tracks)")
print("EDITED     customer 3 CNIC ciphertext replaced with customer 2's")

print("\n--- Step 3: nightly integrity check (scripts/verify_integrity.py) ---")
con.close()
r = subprocess.run([sys.executable, str(ROOT / "scripts" / "verify_integrity.py")], capture_output=True, text=True)
print(r.stdout.strip())
print(f"(exit code {r.returncode})")
print("\nThe app also shows this live: auditors see INVALID on the loan, a red chain-broken banner, "
      "and the officer sees an integrity failure on customer 3.\nRun with --restore to put the clean database back.")
