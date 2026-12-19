"""SQLite schema. Sensitive columns end in _enc and hold AES-256-GCM ciphertext."""
import sqlite3
from pathlib import Path

SCHEMA = """
CREATE TABLE IF NOT EXISTS users (
    id               INTEGER PRIMARY KEY,
    username         TEXT UNIQUE NOT NULL,
    display_name     TEXT NOT NULL,
    role             TEXT NOT NULL CHECK (role IN ('customer','loan_officer','auditor','it_admin')),
    pw_hash          TEXT NOT NULL,                 -- Argon2id encoded hash (includes salt + params)
    totp_secret_enc  TEXT,                          -- AES-GCM encrypted TOTP seed
    totp_enabled     INTEGER NOT NULL DEFAULT 0,
    last_totp_step   INTEGER NOT NULL DEFAULT 0,    -- replay protection
    failed_attempts  INTEGER NOT NULL DEFAULT 0,
    locked_until     TEXT,
    customer_id      INTEGER REFERENCES customers(id),
    signing_pub      BLOB,                          -- Ed25519 public key (officers)
    signing_priv_enc TEXT,                          -- Ed25519 private key, AES-GCM wrapped
    created_at       TEXT NOT NULL
);

CREATE TABLE IF NOT EXISTS customers (
    id                    INTEGER PRIMARY KEY,
    full_name_enc         TEXT NOT NULL,
    national_id_enc       TEXT NOT NULL,
    national_id_bidx      TEXT NOT NULL UNIQUE,      -- HMAC blind index for lookups
    phone_enc             TEXT NOT NULL,
    monthly_income_enc    TEXT NOT NULL,
    repayment_history_enc TEXT NOT NULL,
    created_at            TEXT NOT NULL
);

CREATE TABLE IF NOT EXISTS loans (
    id              INTEGER PRIMARY KEY,
    customer_id     INTEGER NOT NULL REFERENCES customers(id),
    amount          INTEGER NOT NULL CHECK (amount > 0),
    term_months     INTEGER NOT NULL,
    purpose         TEXT NOT NULL,
    status          TEXT NOT NULL DEFAULT 'pending' CHECK (status IN ('pending','approved','rejected')),
    created_at      TEXT NOT NULL,
    decided_by      TEXT,
    decided_at      TEXT,
    decision_reason TEXT,
    signature       TEXT,                            -- Ed25519 signature (base64)
    signer_fpr      TEXT
);

CREATE TABLE IF NOT EXISTS sessions (
    sid         TEXT PRIMARY KEY,
    user_id     INTEGER NOT NULL REFERENCES users(id),
    stage       TEXT NOT NULL CHECK (stage IN ('mfa_pending','mfa_enroll','active')),
    created_at  TEXT NOT NULL,
    last_seen   TEXT NOT NULL,
    ua_hash     TEXT NOT NULL,
    ip          TEXT,
    tmp_secret_enc TEXT,
    revoked     INTEGER NOT NULL DEFAULT 0
);

CREATE TABLE IF NOT EXISTS audit_log (
    id        INTEGER PRIMARY KEY,
    ts        TEXT NOT NULL,
    actor     TEXT NOT NULL,
    role      TEXT NOT NULL,
    action    TEXT NOT NULL,
    target    TEXT NOT NULL,
    outcome   TEXT NOT NULL,
    details   TEXT NOT NULL,
    prev_hash TEXT NOT NULL,
    hash      TEXT NOT NULL
);

-- Prevention layer: the application cannot rewrite history.
CREATE TRIGGER IF NOT EXISTS audit_no_update BEFORE UPDATE ON audit_log
BEGIN SELECT RAISE(ABORT, 'audit_log is append-only'); END;
CREATE TRIGGER IF NOT EXISTS audit_no_delete BEFORE DELETE ON audit_log
BEGIN SELECT RAISE(ABORT, 'audit_log is append-only'); END;

-- A decided loan is final: corrections are new records, never edits.
CREATE TRIGGER IF NOT EXISTS loans_decided_immutable BEFORE UPDATE ON loans
WHEN OLD.status != 'pending'
BEGIN SELECT RAISE(ABORT, 'decided loans are immutable'); END;
"""


def connect(path: Path) -> sqlite3.Connection:
    con = sqlite3.connect(str(path), timeout=10, check_same_thread=False)
    con.row_factory = sqlite3.Row
    con.execute("PRAGMA foreign_keys = ON")
    return con


def init_db(con: sqlite3.Connection) -> None:
    con.executescript(SCHEMA)
    con.commit()
