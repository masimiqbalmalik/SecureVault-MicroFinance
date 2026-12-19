"""Task 2 + 3 demo: key generation, encryption, decryption, signing, verification, end to end.

    python scripts/demo_crypto.py

Uses a throw-away key ring in a temp folder so it never touches the real keys.
"""
import base64
import json
import sqlite3
import sys
import tempfile
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent.parent))

from cryptography.hazmat.primitives import serialization  # noqa: E402
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey  # noqa: E402

from app import auth, config, signing  # noqa: E402
from app.crypto_utils import IntegrityError, KeyRing  # noqa: E402


def title(t):
    print("\n" + "=" * 72 + f"\n {t}\n" + "=" * 72)


with tempfile.TemporaryDirectory() as tmp:
    title("1. KEY GENERATION (envelope encryption)")
    kr = KeyRing.generate(Path(tmp))
    master = (Path(tmp) / "master.key").read_bytes()
    wrapped = (Path(tmp) / "dek.wrapped").read_bytes()
    print(f"master.key   : {len(master) * 8}-bit random key  {master.hex()[:24]}...")
    print(f"dek.wrapped  : AES-256 data key, wrapped by HKDF(master,'kek') with AES-GCM ({len(wrapped)} bytes)")
    print("sub-keys     : audit-chain HMAC, blind-index HMAC, session-cookie HMAC (all HKDF-SHA256)")

    title("2. ENCRYPT A CUSTOMER RECORD AT REST (AES-256-GCM, per-field nonce, AAD = row+column)")
    record = {"full_name": "Ayesha Khan", "national_id": "35202-1234567-1", "monthly_income": "85000"}
    enc = {k: kr.encrypt_field(v, f"customers:1:{k}") for k, v in record.items()}
    for k, v in enc.items():
        print(f"{k:<15} plaintext: {record[k]:<18} -> stored: {v[:46]}...")
    again = kr.encrypt_field("Ayesha Khan", "customers:1:full_name")
    print(f"\nSame name encrypted twice gives different ciphertext (random nonce):\n  {enc['full_name'][:40]}\n  {again[:40]}")

    title("3. DECRYPT (authorised application path)")
    for k, v in enc.items():
        print(f"{k:<15} -> {kr.decrypt_field(v, f'customers:1:{k}')}")

    title("4. ATTACK: flip one byte of the stored ciphertext")
    raw = bytearray(base64.b64decode(enc["national_id"][3:]))
    raw[20] ^= 0x01
    tampered = "v1:" + base64.b64encode(bytes(raw)).decode()
    try:
        kr.decrypt_field(tampered, "customers:1:national_id")
    except IntegrityError as e:
        print(f"BLOCKED  -> IntegrityError: {e}")

    title("5. ATTACK: copy customer 1's CNIC ciphertext into customer 2's row")
    try:
        kr.decrypt_field(enc["national_id"], "customers:2:national_id")
    except IntegrityError as e:
        print(f"BLOCKED  -> IntegrityError: {e}")

    title("6. PASSWORD HASHING (Argon2id m=19 MiB, t=2, p=1)")
    h = auth.hash_password("meadow-lantern-quartz-23")
    print(f"hash     : {h}")
    print(f"verify correct password : {auth.verify_password(h, 'meadow-lantern-quartz-23')}")
    print(f"verify wrong password   : {auth.verify_password(h, 'meadow-lantern-quartz-24')}")

    title("7. DIGITAL SIGNATURE ON A LOAN DECISION (Ed25519)")
    priv = Ed25519PrivateKey.generate()
    pub = priv.public_key().public_bytes(serialization.Encoding.Raw, serialization.PublicFormat.Raw)
    decision = {"loan_id": 17, "customer_id": 1, "amount": 120000, "term_months": 12, "decision": "approved",
                "decision_reason": "Income supports instalment", "decided_by": "officer.amna",
                "decided_at": "2026-12-19T09:14:00+00:00"}
    sig = signing.sign(priv, decision)
    print(f"public key : {pub.hex()}")
    print(f"signature  : {sig}")
    print(f"verify original decision            : {signing.verify(pub, decision, sig)}")
    forged = dict(decision, amount=1200000)
    print(f"verify after amount changed to 1.2M : {signing.verify(pub, forged, sig)}   <- tampering detected")

    title("8. WHAT AN ATTACKER WHO STEALS THE DATABASE FILE SEES")
    if config.DB_PATH.exists():
        con = sqlite3.connect(config.DB_PATH)
        row = con.execute("SELECT id, full_name_enc, national_id_enc, monthly_income_enc FROM customers LIMIT 1").fetchone()
        print(json.dumps({"id": row[0], "full_name_enc": row[1][:50] + "...",
                          "national_id_enc": row[2][:50] + "...", "monthly_income_enc": row[3][:50] + "..."}, indent=2))
    else:
        print("(run scripts/setup.py first to see the real database)")
