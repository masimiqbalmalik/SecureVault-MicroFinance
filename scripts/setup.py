"""One-shot setup: keys -> TLS certificates -> database -> demo data.

    python scripts/setup.py                 # first run
    python scripts/setup.py --reset         # wipe and rebuild (new keys, new data)
    python scripts/setup.py --server-ip 192.168.56.10   # add the lab server's IP to the TLS cert

Writes:
    keys/master.key, keys/dek.wrapped        (envelope encryption keys)
    keys/tls/ca.crt, ca.key                   (lab certificate authority: install ca.crt on clients)
    keys/tls/server.crt, server.key           (ECDSA P-256 server certificate)
    instance/securevault.db                   (SQLite, PII encrypted)
    instance/demo_credentials.json + QR PNGs  (demo logins; delete before any real use)
"""
from __future__ import annotations

import argparse
import getpass
import ipaddress
import json
import os
import shutil
import subprocess
import sys
from datetime import datetime, timedelta, timezone
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent.parent))

import qrcode  # noqa: E402
from cryptography import x509  # noqa: E402
from cryptography.hazmat.primitives import hashes, serialization  # noqa: E402
from cryptography.hazmat.primitives.asymmetric import ec  # noqa: E402
from cryptography.x509.oid import ExtendedKeyUsageOID, NameOID  # noqa: E402

from app import auth, config  # noqa: E402
from app import db as dbm  # noqa: E402
from app.crypto_utils import KeyRing  # noqa: E402
from app.seed import seed  # noqa: E402


def write_key(path: Path, key) -> None:
    path.write_bytes(key.private_bytes(serialization.Encoding.PEM, serialization.PrivateFormat.PKCS8,
                                       serialization.NoEncryption()))


def make_tls(tls_dir: Path, server_ips: list[str]) -> None:
    """Lab CA + server certificate. ECDSA P-256: 128-bit security, small and fast
    handshakes on modest hardware (RSA-3072 gives the same strength at ~10x the CPU)."""
    tls_dir.mkdir(parents=True, exist_ok=True)
    now = datetime.now(timezone.utc)

    ca_key = ec.generate_private_key(ec.SECP256R1())
    ca_name = x509.Name([x509.NameAttribute(NameOID.ORGANIZATION_NAME, "SecureVault Lab"),
                         x509.NameAttribute(NameOID.COMMON_NAME, "SecureVault Lab Root CA")])
    ca_cert = (x509.CertificateBuilder().subject_name(ca_name).issuer_name(ca_name)
               .public_key(ca_key.public_key()).serial_number(x509.random_serial_number())
               .not_valid_before(now - timedelta(minutes=5)).not_valid_after(now + timedelta(days=730))
               .add_extension(x509.BasicConstraints(ca=True, path_length=0), critical=True)
               .add_extension(x509.KeyUsage(False, False, False, False, False, True, True, False, False), critical=True)
               .sign(ca_key, hashes.SHA256()))

    srv_key = ec.generate_private_key(ec.SECP256R1())
    sans = [x509.DNSName("securevault.lab"), x509.DNSName("localhost"),
            x509.IPAddress(ipaddress.ip_address("127.0.0.1"))]
    sans += [x509.IPAddress(ipaddress.ip_address(ip)) for ip in server_ips]
    srv_cert = (x509.CertificateBuilder()
                .subject_name(x509.Name([x509.NameAttribute(NameOID.COMMON_NAME, "securevault.lab")]))
                .issuer_name(ca_name).public_key(srv_key.public_key())
                .serial_number(x509.random_serial_number())
                .not_valid_before(now - timedelta(minutes=5)).not_valid_after(now + timedelta(days=397))
                .add_extension(x509.SubjectAlternativeName(sans), critical=False)
                .add_extension(x509.BasicConstraints(ca=False, path_length=None), critical=True)
                .add_extension(x509.ExtendedKeyUsage([ExtendedKeyUsageOID.SERVER_AUTH]), critical=False)
                .sign(ca_key, hashes.SHA256()))

    write_key(tls_dir / "ca.key", ca_key)
    write_key(tls_dir / "server.key", srv_key)
    (tls_dir / "ca.crt").write_bytes(ca_cert.public_bytes(serialization.Encoding.PEM))
    (tls_dir / "server.crt").write_bytes(srv_cert.public_bytes(serialization.Encoding.PEM))


def restrict_acl(path: Path) -> None:
    """Keys readable only by the account that runs the service."""
    if os.name == "nt":
        user = os.environ.get("USERNAME") or getpass.getuser()
        subprocess.run(["icacls", str(path), "/inheritance:r", "/grant:r", f"{user}:(OI)(CI)F",
                        "/grant:r", "SYSTEM:(OI)(CI)F"], capture_output=True, check=False)
    else:
        os.chmod(path, 0o700)


def main() -> None:
    ap = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    ap.add_argument("--reset", action="store_true", help="delete keys/ and instance/ first")
    ap.add_argument("--server-ip", action="append", default=[], help="extra IP for the TLS certificate")
    ap.add_argument("--customers", type=int, default=24)
    args = ap.parse_args()

    if args.reset:
        for d in (config.KEYS_DIR, config.INSTANCE_DIR):
            shutil.rmtree(d, ignore_errors=True)
    if (config.KEYS_DIR / KeyRing.MASTER_FILE).exists():
        sys.exit("Keys already exist. Use --reset to rebuild everything.")

    print("[1/4] Generating master key and AES-256 data key (envelope encryption)...")
    kr = KeyRing.generate(config.KEYS_DIR)
    print("[2/4] Creating lab CA and ECDSA P-256 server certificate...")
    make_tls(config.KEYS_DIR / "tls", args.server_ip)
    restrict_acl(config.KEYS_DIR)

    print("[3/4] Creating database schema...")
    config.INSTANCE_DIR.mkdir(parents=True, exist_ok=True)
    con = dbm.connect(config.DB_PATH)
    dbm.init_db(con)

    print(f"[4/4] Seeding {args.customers} customers, staff accounts and signed loan decisions...")
    creds = seed(con, kr, n_customers=args.customers)
    con.close()

    out = config.INSTANCE_DIR / "demo_credentials.json"
    out.write_text(json.dumps(creds, indent=2), encoding="utf-8")
    for user, c in creds.items():
        if c["totp_secret"]:
            qrcode.make(auth.provisioning_uri(c["totp_secret"], user)).save(config.INSTANCE_DIR / f"totp_{user}.png")
    restrict_acl(config.INSTANCE_DIR)

    print("\nDone. Demo accounts (scan instance/totp_<user>.png into an authenticator app):")
    for user, c in creds.items():
        print(f"  {user:<15} {c['role']:<13} password: {c['password']:<28} MFA: {'enrolled' if c['totp_secret'] else 'enrols at first login'}")
    print(f"\nTrust keys/tls/ca.crt on lab clients, then run:  python run.py   ->  https://localhost:{config.HTTPS_PORT}")


if __name__ == "__main__":
    main()
