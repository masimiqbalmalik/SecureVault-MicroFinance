"""Performance vs strength: measure our crypto choices on THIS machine.

    python scripts/benchmark.py        -> prints a table, writes results/benchmark.json

The design note quotes these numbers to justify Argon2id parameters, AES-256-GCM,
Ed25519 vs RSA-3072, and ECDSA P-256 for TLS.
"""
import hashlib
import json
import os
import platform
import sys
import time
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent.parent))

from argon2 import PasswordHasher, Type  # noqa: E402
from cryptography.hazmat.primitives import hashes  # noqa: E402
from cryptography.hazmat.primitives.asymmetric import ec, ed25519, padding, rsa  # noqa: E402
from cryptography.hazmat.primitives.ciphers.aead import AESGCM  # noqa: E402

OUT = Path(__file__).resolve().parent.parent / "results" / "benchmark.json"


def bench(fn, n):
    fn()
    t = time.perf_counter()
    for _ in range(n):
        fn()
    return (time.perf_counter() - t) / n * 1000  # ms per op


res = {"machine": {"cpu": platform.processor(), "cores": os.cpu_count(), "python": platform.python_version(),
                   "os": platform.platform()}, "results": {}}
R = res["results"]

print(f"Machine: {res['machine']['cpu']} | {res['machine']['cores']} logical cores\n")
print(f"{'Operation':<52}{'ms/op':>10}{'ops/sec':>12}")
print("-" * 74)


def row(name, ms):
    R[name] = {"ms": round(ms, 4), "ops_per_sec": round(1000 / ms, 1)}
    print(f"{name:<52}{ms:>10.3f}{1000 / ms:>12,.0f}")


# Password hashing options
row("SHA-256 (unsalted, what NOT to do)", bench(lambda: hashlib.sha256(b"meadow-lantern-quartz-23").digest(), 20000))
row("MD5 (legacy, what NOT to do)", bench(lambda: hashlib.md5(b"meadow-lantern-quartz-23").digest(), 20000))
for m, t in [(19 * 1024, 2), (46 * 1024, 1), (64 * 1024, 3)]:
    ph = PasswordHasher(time_cost=t, memory_cost=m, parallelism=1, type=Type.ID)
    row(f"Argon2id m={m // 1024}MiB t={t} p=1" + ("  <- chosen" if m == 19 * 1024 else ""),
        bench(lambda: ph.hash("meadow-lantern-quartz-23"), 8))
row("PBKDF2-SHA256 600k iterations (alternative)",
    bench(lambda: hashlib.pbkdf2_hmac("sha256", b"pw", b"salt" * 4, 600_000), 3))

# Symmetric encryption of one customer field
key = AESGCM.generate_key(256)
aes = AESGCM(key)
nonce = os.urandom(12)
field = b"35202-1234567-1"
row("AES-256-GCM encrypt one field  <- chosen", bench(lambda: aes.encrypt(os.urandom(12), field, b"ctx"), 20000))
ct = aes.encrypt(nonce, field, b"ctx")
row("AES-256-GCM decrypt one field", bench(lambda: aes.decrypt(nonce, ct, b"ctx"), 20000))
blob = os.urandom(1024 * 1024)
ms = bench(lambda: aes.encrypt(nonce, blob, None), 20)
row("AES-256-GCM encrypt 1 MiB", ms)
R["aes_gcm_throughput_MBps"] = round(1000 / ms, 1)

# Signatures for loan decisions
msg = b'{"loan_id":17,"amount":120000,"decision":"approved"}'
ed = ed25519.Ed25519PrivateKey.generate()
row("Ed25519 sign  <- chosen", bench(lambda: ed.sign(msg), 2000))
sig = ed.sign(msg)
row("Ed25519 verify", bench(lambda: ed.public_key().verify(sig, msg), 2000))
rsa_key = rsa.generate_private_key(public_exponent=65537, key_size=3072)
pss = padding.PSS(mgf=padding.MGF1(hashes.SHA256()), salt_length=padding.PSS.MAX_LENGTH)
row("RSA-3072 PSS sign (rejected)", bench(lambda: rsa_key.sign(msg, pss, hashes.SHA256()), 100))
rsig = rsa_key.sign(msg, pss, hashes.SHA256())
row("RSA-3072 PSS verify", bench(lambda: rsa_key.public_key().verify(rsig, msg, pss, hashes.SHA256()), 1000))
row("RSA-3072 key generation", bench(lambda: rsa.generate_private_key(public_exponent=65537, key_size=3072), 3))
row("Ed25519 key generation", bench(ed25519.Ed25519PrivateKey.generate, 2000))
ec_key = ec.generate_private_key(ec.SECP256R1())
row("ECDSA P-256 sign (TLS server cert)", bench(lambda: ec_key.sign(msg, ec.ECDSA(hashes.SHA256())), 2000))

OUT.parent.mkdir(exist_ok=True)
OUT.write_text(json.dumps(res, indent=2))
chosen = R["Argon2id m=19MiB t=2 p=1  <- chosen"]["ms"]
print(f"\nArgon2id chosen profile: {chosen:.0f} ms per login (user does not notice), "
      f"but an offline attacker gets only ~{1000 / chosen:.0f} guesses/sec/core vs "
      f"{R['MD5 (legacy, what NOT to do)']['ops_per_sec']:,.0f}/sec for MD5.")
print(f"Saved {OUT}")
