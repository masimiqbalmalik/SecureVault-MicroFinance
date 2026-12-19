"""Authentication: Argon2id password hashing, password policy, TOTP MFA.

Why Argon2id and not SHA-256/bcrypt:
  * SHA-256 is designed to be fast: a GPU tries billions of guesses a second.
  * bcrypt is fine but not memory-hard, so GPUs/ASICs still have an edge.
  * Argon2id (PHC winner, OWASP first choice) is memory-hard: every guess needs
    19 MiB of RAM, which kills GPU parallelism. Salt is random per hash and
    stored inside the encoded hash string.
"""
from __future__ import annotations

import hmac
import time
from pathlib import Path

import pyotp
from argon2 import PasswordHasher, Type
from argon2.exceptions import InvalidHashError, VerificationError, VerifyMismatchError

from . import config

ph = PasswordHasher(
    time_cost=config.ARGON2_TIME_COST,
    memory_cost=config.ARGON2_MEMORY_KIB,
    parallelism=config.ARGON2_PARALLELISM,
    hash_len=32,
    salt_len=16,
    type=Type.ID,
)

# Verified against when the username does not exist, so "unknown user" and
# "wrong password" take the same time (no username enumeration by timing).
DUMMY_HASH = ph.hash("not-a-real-password-used-for-timing-only")

_COMMON_FILE = Path(__file__).parent / "data" / "common_passwords.txt"
COMMON_PASSWORDS = {
    line.strip().lower() for line in _COMMON_FILE.read_text(encoding="utf-8").splitlines() if line.strip()
}


def hash_password(password: str) -> str:
    return ph.hash(password)


def verify_password(stored_hash: str, password: str) -> bool:
    try:
        return ph.verify(stored_hash, password)
    except (VerifyMismatchError, VerificationError, InvalidHashError):
        return False


def needs_rehash(stored_hash: str) -> bool:
    """True when the hash was made with weaker parameters than today's config."""
    return ph.check_needs_rehash(stored_hash)


def policy_errors(password: str, username: str = "") -> list[str]:
    """Length-first policy (NIST SP 800-63B): long passphrases, no composition rules,
    reject known-breached/common passwords and passwords containing the username."""
    errors = []
    if len(password) < config.MIN_PASSWORD_LENGTH:
        errors.append(f"Use at least {config.MIN_PASSWORD_LENGTH} characters.")
    if password.lower() in COMMON_PASSWORDS:
        errors.append("This password appears in breached-password lists.")
    if username and username.split(".")[-1].lower() in password.lower():
        errors.append("Password must not contain your username.")
    return errors


# ----------------------------------------------------------------- TOTP (RFC 6238)
def new_totp_secret() -> str:
    return pyotp.random_base32()  # 160-bit secret


def provisioning_uri(secret: str, username: str) -> str:
    return pyotp.TOTP(secret).provisioning_uri(name=username, issuer_name="SecureVault")


def verify_totp(secret: str, code: str, last_used_step: int) -> tuple[bool, int]:
    """Check a 6-digit code against the current +/- window.

    Returns (ok, step). A step at or before `last_used_step` is rejected,
    so a code sniffed or shoulder-surfed once cannot be replayed.
    """
    code = (code or "").strip()
    if len(code) != 6 or not code.isdigit():
        return False, last_used_step
    totp = pyotp.TOTP(secret)
    now_step = int(time.time()) // 30
    for offset in range(-config.TOTP_VALID_WINDOW, config.TOTP_VALID_WINDOW + 1):
        step = now_step + offset
        if hmac.compare_digest(totp.at(step * 30), code):
            if step <= (last_used_step or 0):
                return False, last_used_step      # replay
            return True, step
    return False, last_used_step
