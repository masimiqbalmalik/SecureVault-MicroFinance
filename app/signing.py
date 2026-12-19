"""Digital signatures on loan decisions (Ed25519).

Every officer has their own Ed25519 key pair. When they approve or reject a
loan, the decision record is signed with their private key; the public key is
stored with the user. Auditors (or a regulator) can later verify that:
  * the decision was made by that officer (authenticity / non-repudiation), and
  * nobody changed the amount, outcome or reason afterwards (integrity).

Why Ed25519 instead of RSA-3072: same ~128-bit security, 64-byte signatures,
and signing is ~50x faster on our modest office hardware (see benchmark).
Why asymmetric here at all (and not an HMAC): with an HMAC anyone holding the
key could forge a decision, including IT staff. A signature can only be made
by the officer's own key but can be checked by anyone with the public key.
"""
from __future__ import annotations

import base64

from cryptography.exceptions import InvalidSignature
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey, Ed25519PublicKey

from .crypto_utils import canonical_json

SIGNED_FIELDS = ("loan_id", "customer_id", "amount", "term_months", "decision",
                 "decision_reason", "decided_by", "decided_at")


def decision_payload(loan) -> dict:
    """The exact fields covered by the signature, rebuilt from a DB row."""
    return {
        "loan_id": loan["id"],
        "customer_id": loan["customer_id"],
        "amount": loan["amount"],
        "term_months": loan["term_months"],
        "decision": loan["status"],
        "decision_reason": loan["decision_reason"],
        "decided_by": loan["decided_by"],
        "decided_at": loan["decided_at"],
    }


def sign(private_key: Ed25519PrivateKey, payload: dict) -> str:
    return base64.b64encode(private_key.sign(canonical_json(payload))).decode()


def verify(public_raw: bytes, payload: dict, signature_b64: str | None) -> bool:
    if not signature_b64:
        return False
    try:
        Ed25519PublicKey.from_public_bytes(public_raw).verify(
            base64.b64decode(signature_b64), canonical_json(payload))
        return True
    except (InvalidSignature, ValueError):
        return False
