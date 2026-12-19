"""Cryptographic building blocks for SecureVault.

Key hierarchy (envelope encryption):

    master.key (32 random bytes, file readable only by the service account)
      |-- HKDF-SHA256 "kek"              -> Key-Encryption Key
      |      `-- unwraps dek.wrapped     -> Data-Encryption Key (AES-256-GCM)
      |-- HKDF-SHA256 "audit-chain"      -> HMAC key for the tamper-evident audit log
      |-- HKDF-SHA256 "blind-index"      -> HMAC key for searchable CNIC lookups
      |-- HKDF-SHA256 "flask-session"    -> HMAC key that signs session cookies
      `-- HKDF-SHA256 "signing-key-wrap" -> AES key protecting officers' Ed25519 keys

Why envelope encryption: rotating the master key only re-wraps the 32-byte DEK
instead of re-encrypting every customer row.

Why one symmetric cipher for data at rest (AES-256-GCM): it is authenticated
(tampering raises an error instead of returning garbage), it has hardware
support (AES-NI) on our office PCs, and every field gets a fresh 96-bit nonce.
"""
from __future__ import annotations

import base64
import hashlib
import hmac
import json
import os
from pathlib import Path

from cryptography.exceptions import InvalidTag
from cryptography.hazmat.primitives import hashes
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey
from cryptography.hazmat.primitives.ciphers.aead import AESGCM
from cryptography.hazmat.primitives.kdf.hkdf import HKDF


class IntegrityError(Exception):
    """Raised when a ciphertext, signature or MAC fails verification."""


def _hkdf(master: bytes, info: str, length: int = 32) -> bytes:
    return HKDF(algorithm=hashes.SHA256(), length=length,
                salt=b"securevault-v1", info=info.encode()).derive(master)


def canonical_json(obj) -> bytes:
    """Deterministic JSON so the same record always hashes/signs identically."""
    return json.dumps(obj, sort_keys=True, separators=(",", ":"), ensure_ascii=False).encode()


class KeyRing:
    MASTER_FILE = "master.key"
    DEK_FILE = "dek.wrapped"
    DEK_AAD = b"securevault-dek-v1"

    def __init__(self, keys_dir: Path):
        keys_dir = Path(keys_dir)
        master = (keys_dir / self.MASTER_FILE).read_bytes()
        if len(master) != 32:
            raise ValueError("master.key must be exactly 32 bytes")
        kek = _hkdf(master, "kek")
        wrapped = (keys_dir / self.DEK_FILE).read_bytes()
        try:
            dek = AESGCM(kek).decrypt(wrapped[:12], wrapped[12:], self.DEK_AAD)
        except InvalidTag as exc:
            raise IntegrityError("DEK could not be unwrapped: wrong master key or tampered dek.wrapped") from exc
        self._aes = AESGCM(dek)
        self._audit_key = _hkdf(master, "audit-chain")
        self._bidx_key = _hkdf(master, "blind-index")
        self._wrap_key = AESGCM(_hkdf(master, "signing-key-wrap"))
        self.session_secret = _hkdf(master, "flask-session")

    # ------------------------------------------------------------------ setup
    @classmethod
    def generate(cls, keys_dir: Path, overwrite: bool = False) -> "KeyRing":
        """Create a fresh master key and a wrapped 256-bit DEK."""
        keys_dir = Path(keys_dir)
        keys_dir.mkdir(parents=True, exist_ok=True)
        master_path = keys_dir / cls.MASTER_FILE
        if master_path.exists() and not overwrite:
            raise FileExistsError(f"{master_path} exists; refusing to overwrite keys")
        master = os.urandom(32)                       # CSPRNG
        dek = AESGCM.generate_key(bit_length=256)
        nonce = os.urandom(12)
        wrapped = nonce + AESGCM(_hkdf(master, "kek")).encrypt(nonce, dek, cls.DEK_AAD)
        master_path.write_bytes(master)
        (keys_dir / cls.DEK_FILE).write_bytes(wrapped)
        return cls(keys_dir)

    # ------------------------------------------------- field-level encryption
    def encrypt_field(self, plaintext: str | None, context: str) -> str | None:
        """AES-256-GCM encrypt one field.

        `context` (e.g. "customers:7:national_id") is bound as associated data,
        so a ciphertext copied into another row or column fails to decrypt.
        """
        if plaintext is None:
            return None
        nonce = os.urandom(12)
        ct = self._aes.encrypt(nonce, str(plaintext).encode(), context.encode())
        return "v1:" + base64.b64encode(nonce + ct).decode()

    def decrypt_field(self, token: str | None, context: str) -> str | None:
        if token is None:
            return None
        version, _, b64 = token.partition(":")
        if version != "v1":
            raise IntegrityError(f"unknown ciphertext version for {context}")
        raw = base64.b64decode(b64)
        try:
            return self._aes.decrypt(raw[:12], raw[12:], context.encode()).decode()
        except InvalidTag as exc:
            raise IntegrityError(f"ciphertext for {context} failed authentication (tampered or moved)") from exc

    def blind_index(self, value: str) -> str:
        """Keyed hash so staff can look a customer up by CNIC without decrypting every row."""
        normalized = "".join(ch for ch in value if ch.isdigit())
        return hmac.new(self._bidx_key, normalized.encode(), hashlib.sha256).hexdigest()

    # ------------------------------------------------------------- audit MAC
    def audit_mac(self, data: bytes) -> str:
        return hmac.new(self._audit_key, data, hashlib.sha256).hexdigest()

    # ------------------------------------------------------ signing key wrap
    def wrap_signing_key(self, private_key: Ed25519PrivateKey, username: str) -> str:
        from cryptography.hazmat.primitives import serialization as s
        raw = private_key.private_bytes(s.Encoding.Raw, s.PrivateFormat.Raw, s.NoEncryption())
        nonce = os.urandom(12)
        return base64.b64encode(nonce + self._wrap_key.encrypt(nonce, raw, username.encode())).decode()

    def unwrap_signing_key(self, blob: str, username: str) -> Ed25519PrivateKey:
        raw = base64.b64decode(blob)
        try:
            key = self._wrap_key.decrypt(raw[:12], raw[12:], username.encode())
        except InvalidTag as exc:
            raise IntegrityError(f"signing key for {username} failed authentication") from exc
        return Ed25519PrivateKey.from_private_bytes(key)


def fingerprint(public_raw: bytes) -> str:
    """Short SHA-256 fingerprint of a public key, shown to auditors."""
    return hashlib.sha256(public_raw).hexdigest()[:16]
