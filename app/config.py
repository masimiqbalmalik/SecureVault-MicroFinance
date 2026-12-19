"""Central configuration for SecureVault.

Every value here is a deliberate security decision. The reasoning behind each
one is in docs/design_note.docx; the short version is in the comments.
"""
from datetime import timedelta
from pathlib import Path

BASE_DIR = Path(__file__).resolve().parent.parent
INSTANCE_DIR = BASE_DIR / "instance"          # database + demo credentials (never commit)
KEYS_DIR = BASE_DIR / "keys"                  # master key, wrapped DEK, TLS certs (never commit)
DB_PATH = INSTANCE_DIR / "securevault.db"

# --- Password hashing: Argon2id -------------------------------------------
# OWASP minimum profile (m=19 MiB, t=2, p=1). On our lab hardware one hash
# takes ~30-60 ms (see results/benchmark.json): invisible to a user logging in,
# but it caps an offline attacker at a few dozen guesses per second per core.
ARGON2_TIME_COST = 2
ARGON2_MEMORY_KIB = 19 * 1024
ARGON2_PARALLELISM = 1

MIN_PASSWORD_LENGTH = 12

# --- Online guessing controls ----------------------------------------------
LOCKOUT_THRESHOLD = 5            # failed password or TOTP attempts
LOCKOUT_MINUTES = 15             # temporary lock, so an attacker cannot lock staff out for a whole day
LOGIN_RATE_PER_IP_PER_MIN = 20   # per source IP, covers password spraying across accounts

# --- Sessions ---------------------------------------------------------------
# Officers log in once per shift (8 h absolute) and are logged out after
# 30 minutes of inactivity: the friction line we chose for fast loan approval.
SESSION_IDLE = timedelta(minutes=30)
SESSION_ABSOLUTE = timedelta(hours=8)

# --- MFA / step-up ----------------------------------------------------------
TOTP_VALID_WINDOW = 1              # accept the previous/next 30 s code (clock drift)
STEP_UP_AMOUNT_PKR = 250_000       # decisions above this need a fresh TOTP code

# --- Network ----------------------------------------------------------------
HTTPS_PORT = 8443
