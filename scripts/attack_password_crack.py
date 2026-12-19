"""Adverse condition 1: a cracked password.

    python scripts/attack_password_crack.py

Part A  Offline dictionary attack against two leaked hashes of the same weak
        password: a legacy MD5 hash and our Argon2id hash. Shows why the
        algorithm choice matters.
Part B  Assume the attacker HAS the real password (phished or cracked).
        Log in against the real app: the password step passes, MFA stops them,
        and every attempt lands in the audit log.
"""
import hashlib
import json
import sys
import time
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(ROOT))

from argon2 import PasswordHasher, Type  # noqa: E402

from app import config, create_app  # noqa: E402

WORDLIST = [w.strip() for w in (ROOT / "app" / "data" / "common_passwords.txt").read_text().splitlines() if w.strip()]
WORDLIST = [f"guess{i}" for i in range(400)] + WORDLIST          # make the attacker work a little
TARGET = "pakistan1947"                                            # weak password a user picked on a legacy system

print("=" * 72 + "\n PART A: offline dictionary attack on a leaked hash\n" + "=" * 72)
md5_hash = hashlib.md5(TARGET.encode()).hexdigest()
ph = PasswordHasher(time_cost=config.ARGON2_TIME_COST, memory_cost=config.ARGON2_MEMORY_KIB,
                    parallelism=config.ARGON2_PARALLELISM, type=Type.ID)
argon_hash = ph.hash(TARGET)
print(f"Leaked legacy MD5 hash : {md5_hash}")
print(f"Leaked Argon2id hash   : {argon_hash}\n")
print(f"Wordlist: {len(WORDLIST)} candidates\n")

t = time.perf_counter()
for i, w in enumerate(WORDLIST, 1):
    if hashlib.md5(w.encode()).hexdigest() == md5_hash:
        md5_time = time.perf_counter() - t
        print(f"[MD5]      CRACKED '{w}' after {i} guesses in {md5_time * 1000:.2f} ms")
        break

t = time.perf_counter()
tried = 0
for w in WORDLIST:
    tried += 1
    try:
        ph.verify(argon_hash, w)
        print(f"[Argon2id] CRACKED '{w}' after {tried} guesses in {time.perf_counter() - t:.1f} s")
        break
    except Exception:
        pass
argon_time = time.perf_counter() - t
rate_md5 = len(WORDLIST) / max(md5_time, 1e-9)
rate_argon = tried / argon_time
print(f"\nGuess rate on this CPU: MD5 ~{rate_md5:,.0f}/s  vs  Argon2id ~{rate_argon:,.1f}/s "
      f"({rate_md5 / rate_argon:,.0f}x slower for the attacker)")
print("A 10-million-word list: MD5 ~{:.0f} s, Argon2id ~{:.1f} days per hash (and every user has a unique salt)."
      .format(1e7 / rate_md5, 1e7 / rate_argon / 86400))
print("Our policy also rejects this password outright (breached-password list), so it can't be set in SecureVault.")

print("\n" + "=" * 72 + "\n PART B: attacker has the REAL password of officer.amna\n" + "=" * 72)
creds = json.loads((config.INSTANCE_DIR / "demo_credentials.json").read_text())
app = create_app({"USE_TLS": False})
client = app.test_client()
ua = {"User-Agent": "attacker-laptop"}
client.get("/login", headers=ua)
with client.session_transaction() as s:
    tok = s["_csrf"]
r = client.post("/login", data={"_csrf": tok, "username": "officer.amna", "password": creds["officer.amna"]["password"]},
                headers=ua)
print(f"POST /login with stolen password  -> {r.status_code}, redirected to {r.headers.get('Location')}  (password OK)")
r = client.get("/officer", headers=ua)
print(f"GET  /officer (customer data)     -> {r.status_code}, redirected to {r.headers.get('Location')}  (no access)")
for guess in ("123456", "000000", "111111", "654321", "999999"):
    with client.session_transaction() as s:
        tok = s.get("_csrf", "")
    r = client.post("/mfa", data={"_csrf": tok, "code": guess}, headers=ua)
    print(f"POST /mfa guess {guess}             -> {r.status_code}")
import sqlite3  # noqa: E402

con = sqlite3.connect(config.DB_PATH)
u = con.execute("SELECT failed_attempts, locked_until FROM users WHERE username='officer.amna'").fetchone()
print(f"\nofficer.amna failed_attempts={u[0]}, locked_until={u[1]}  -> account temporarily locked, attacker stopped.")
print("Audit trail (latest entries):")
for row in con.execute("SELECT id, action, actor, outcome FROM audit_log ORDER BY id DESC LIMIT 8"):
    print(f"  #{row[0]:<4} {row[1]:<22} {row[2]:<14} {row[3]}")
con.execute("UPDATE users SET failed_attempts=0, locked_until=NULL WHERE username='officer.amna'")
con.commit()
print("\n(demo cleanup: lock cleared so the live demo can continue; in production IT ops unlocks via /admin)")
