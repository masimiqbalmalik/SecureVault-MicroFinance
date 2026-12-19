"""Tamper-evident audit trail (hash chain keyed with HMAC-SHA256).

Each entry stores   hash_n = HMAC(audit_key, hash_{n-1} || canonical_json(entry_n)).

* Prevention: SQLite triggers make audit_log append-only for the application.
* Detection: anyone who bypasses the triggers (DB admin, stolen file) and edits,
  inserts or deletes a row breaks the chain at that row. Because the chain is
  keyed, an attacker without the master key cannot recompute valid hashes.
The log never stores PII values, only IDs, so auditors can read it freely.
"""
from __future__ import annotations

import json
import threading
from datetime import datetime, timezone

from .crypto_utils import KeyRing, canonical_json

GENESIS = "0" * 64
_lock = threading.Lock()   # one writer at a time keeps prev_hash consistent


def _record(ts, actor, role, action, target, outcome, details) -> dict:
    return {"ts": ts, "actor": actor, "role": role, "action": action,
            "target": target, "outcome": outcome, "details": details}


def append(con, keyring: KeyRing, actor: str, role: str, action: str,
           target: str = "", outcome: str = "success", details: dict | None = None) -> str:
    details = details or {}
    with _lock:
        row = con.execute("SELECT hash FROM audit_log ORDER BY id DESC LIMIT 1").fetchone()
        prev_hash = row["hash"] if row else GENESIS
        ts = datetime.now(timezone.utc).isoformat(timespec="seconds")
        rec = _record(ts, actor, role, action, target, outcome, details)
        digest = keyring.audit_mac(prev_hash.encode() + canonical_json(rec))
        con.execute(
            "INSERT INTO audit_log (ts, actor, role, action, target, outcome, details, prev_hash, hash)"
            " VALUES (?,?,?,?,?,?,?,?,?)",
            (ts, actor, role, action, target, outcome,
             canonical_json(details).decode(), prev_hash, digest))
        con.commit()
    return digest


def verify_chain(con, keyring: KeyRing) -> dict:
    """Walk the whole log. Returns ok/checked/first_bad_id/reason/head."""
    expected_prev = GENESIS
    expected_id = None
    checked = 0
    for row in con.execute("SELECT * FROM audit_log ORDER BY id"):
        if expected_id is not None and row["id"] != expected_id:
            return {"ok": False, "checked": checked, "first_bad_id": expected_id,
                    "reason": f"entries {expected_id}..{row['id'] - 1} are missing (deleted)", "head": None}
        if row["prev_hash"] != expected_prev:
            return {"ok": False, "checked": checked, "first_bad_id": row["id"],
                    "reason": "prev_hash does not match the previous entry (row inserted, removed or reordered)",
                    "head": None}
        rec = _record(row["ts"], row["actor"], row["role"], row["action"], row["target"],
                      row["outcome"], json.loads(row["details"]))
        if keyring.audit_mac(expected_prev.encode() + canonical_json(rec)) != row["hash"]:
            return {"ok": False, "checked": checked, "first_bad_id": row["id"],
                    "reason": "content does not match its HMAC (row edited)", "head": None}
        expected_prev = row["hash"]
        expected_id = row["id"] + 1
        checked += 1
    return {"ok": True, "checked": checked, "first_bad_id": None, "reason": "", "head": expected_prev}
