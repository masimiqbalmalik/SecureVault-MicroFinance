"""SecureVault Micro-Finance: internal web application.

Request pipeline (every request):
  1. TamperEvidentSessionInterface verifies the HMAC-SHA256 signature on the cookie.
     A modified cookie is detected, logged and treated as "logged out".
  2. load_session() looks up the server-side session (idle + absolute timeout,
     User-Agent binding, revocation).
  3. CSRF token check on every POST.
  4. rbac.require() enforces role permissions; views add ownership checks.
  5. Security headers are added to every response.
"""
from __future__ import annotations

import base64
import csv
import hashlib
import hmac
import io
import json
import secrets
import time
from collections import defaultdict, deque
from datetime import datetime, timedelta, timezone
from pathlib import Path

import qrcode
from flask import (Flask, Response, abort, current_app, flash, g, redirect,
                   render_template, request, session, url_for)
from flask.sessions import SecureCookieSessionInterface
from itsdangerous import BadSignature, SignatureExpired

from . import audit, auth, config, rbac, signing
from . import db as dbm
from .crypto_utils import IntegrityError, KeyRing, fingerprint


# --------------------------------------------------------------------------- sessions
class TamperEvidentSessionInterface(SecureCookieSessionInterface):
    """Flask's signed cookie, upgraded from HMAC-SHA1 to HMAC-SHA256, and made
    to *report* a bad signature instead of silently discarding it."""
    digest_method = staticmethod(hashlib.sha256)

    def open_session(self, app, request):
        serializer = self.get_signing_serializer(app)
        if serializer is None:
            return None
        value = request.cookies.get(self.get_cookie_name(app))
        if not value:
            return self.session_class()
        max_age = int(app.permanent_session_lifetime.total_seconds())
        try:
            return self.session_class(serializer.loads(value, max_age=max_age))
        except SignatureExpired:
            return self.session_class()
        except BadSignature:
            request.environ["securevault.cookie_tampered"] = True
            return self.session_class()


def utcnow() -> datetime:
    return datetime.now(timezone.utc)


def iso(dt: datetime) -> str:
    return dt.isoformat(timespec="seconds")


def get_db():
    if "db" not in g:
        g.db = dbm.connect(current_app.config["DB_PATH"])
    return g.db


def keyring() -> KeyRing:
    return current_app.extensions["keyring"]


def log_event(action: str, target: str = "", outcome: str = "success", actor: str | None = None, **details):
    """Write one entry to the hash-chained audit log. Never pass PII values here."""
    user = g.get("user") or g.get("pending")
    details.setdefault("ip", request.remote_addr if request else None)
    audit.append(get_db(), keyring(),
                 actor=actor or (user["username"] if user else "anonymous"),
                 role=user["role"] if user else "-",
                 action=action, target=target, outcome=outcome, details=details)


# --------------------------------------------------------------------------- helpers
_rate: dict[str, deque] = defaultdict(deque)


def rate_ok(ip: str) -> bool:
    """Sliding one-minute window per source IP (password spraying control)."""
    now = time.time()
    q = _rate[ip]
    while q and now - q[0] > 60:
        q.popleft()
    if len(q) >= config.LOGIN_RATE_PER_IP_PER_MIN:
        return False
    q.append(now)
    return True


def ua_hash() -> str:
    return hashlib.sha256((request.headers.get("User-Agent") or "").encode()).hexdigest()


def mask_cnic(cnic: str) -> str:
    return "*****-*****" + cnic[-3:]


def mask_name(name: str) -> str:
    return " ".join(p[0] + "." for p in name.split())


def decrypt_customer(row, full: bool = True) -> dict:
    """Decrypt one customer row. Integrity failures are reported, not hidden."""
    kr = keyring()
    cid = row["id"]
    out = {"id": cid, "integrity_ok": True}
    try:
        out["full_name"] = kr.decrypt_field(row["full_name_enc"], f"customers:{cid}:full_name")
        out["national_id"] = kr.decrypt_field(row["national_id_enc"], f"customers:{cid}:national_id")
        out["phone"] = kr.decrypt_field(row["phone_enc"], f"customers:{cid}:phone")
        out["monthly_income"] = int(kr.decrypt_field(row["monthly_income_enc"], f"customers:{cid}:monthly_income"))
        out["repayment_history"] = json.loads(
            kr.decrypt_field(row["repayment_history_enc"], f"customers:{cid}:repayment_history"))
    except IntegrityError as exc:
        out.update(integrity_ok=False, error=str(exc), full_name="[integrity failure]",
                   national_id="?????-???????-?", phone="?", monthly_income=0, repayment_history=[])
        log_event("DATA_INTEGRITY_FAILURE", target=f"customer:{cid}", outcome="detected", error=str(exc))
    if not full:
        out["full_name"] = mask_name(out["full_name"])
        out["national_id"] = mask_cnic(out["national_id"])
        out["phone"] = "03**-*******"
        out["monthly_income"] = None
    return out


def verify_loan_signature(loan) -> bool | None:
    if loan["status"] == "pending":
        return None
    signer = get_db().execute("SELECT signing_pub FROM users WHERE username=?", (loan["decided_by"],)).fetchone()
    if not signer or not signer["signing_pub"]:
        return False
    if fingerprint(signer["signing_pub"]) != loan["signer_fpr"]:
        return False
    return signing.verify(signer["signing_pub"], signing.decision_payload(loan), loan["signature"])


def start_session(user, stage: str) -> None:
    sid = secrets.token_urlsafe(32)
    now = iso(utcnow())
    get_db().execute("INSERT INTO sessions (sid,user_id,stage,created_at,last_seen,ua_hash,ip) VALUES (?,?,?,?,?,?,?)",
                     (sid, user["id"], stage, now, now, ua_hash(), request.remote_addr))
    get_db().commit()
    session.clear()                       # new session id at every privilege change (anti-fixation)
    session["sid"] = sid
    session["_csrf"] = secrets.token_urlsafe(32)
    session.permanent = True


def end_session(sid: str) -> None:
    get_db().execute("UPDATE sessions SET revoked=1 WHERE sid=?", (sid,))
    get_db().commit()
    session.clear()


def register_failure(user) -> None:
    attempts = user["failed_attempts"] + 1
    locked_until = None
    if attempts >= config.LOCKOUT_THRESHOLD:
        locked_until = iso(utcnow() + timedelta(minutes=config.LOCKOUT_MINUTES))
        log_event("ACCOUNT_LOCKED", target=f"user:{user['username']}", outcome="locked",
                  actor=user["username"], attempts=attempts)
    get_db().execute("UPDATE users SET failed_attempts=?, locked_until=? WHERE id=?",
                     (attempts, locked_until, user["id"]))
    get_db().commit()


def is_locked(user) -> bool:
    return bool(user["locked_until"]) and datetime.fromisoformat(user["locked_until"]) > utcnow()


def day_series(timestamps, days: int = 7) -> list[int]:
    """Counts per UTC day for the last `days` days (oldest first), from ISO timestamps."""
    today = utcnow().date()
    counts = [0] * days
    for ts in timestamps:
        if not ts:
            continue
        age = (today - datetime.fromisoformat(ts).date()).days
        if 0 <= age < days:
            counts[days - 1 - age] += 1
    return counts


def spark(values, w: int = 96, h: int = 26) -> str:
    """SVG polyline points for a sparkline (rendered in templates, no JS)."""
    if not values:
        return ""
    hi = max(values) or 1
    step = w / max(len(values) - 1, 1)
    return " ".join(f"{i * step:.1f},{h - 2 - (v / hi) * (h - 4):.1f}" for i, v in enumerate(values))


def initials(name: str) -> str:
    parts = [p for p in (name or "?").replace(".", " ").split() if p]
    return "".join(p[0] for p in parts[:2]).upper()


SECURITY_OUTCOMES = ("blocked", "denied", "locked", "detected", "failed")


def qr_data_uri(uri: str) -> str:
    buf = io.BytesIO()
    qrcode.make(uri, box_size=6, border=2).save(buf, format="PNG")
    return "data:image/png;base64," + base64.b64encode(buf.getvalue()).decode()


# --------------------------------------------------------------------------- app factory
def create_app(overrides: dict | None = None) -> Flask:
    app = Flask(__name__)
    app.config.update(DB_PATH=config.DB_PATH, KEYS_DIR=config.KEYS_DIR, USE_TLS=True)
    if overrides:
        app.config.update(overrides)

    kr = KeyRing(app.config["KEYS_DIR"])
    app.extensions["keyring"] = kr
    app.secret_key = kr.session_secret
    app.session_interface = TamperEvidentSessionInterface()
    app.config.update(
        SESSION_COOKIE_NAME="sv_session",
        SESSION_COOKIE_HTTPONLY=True,                     # JS cannot read it (XSS theft)
        SESSION_COOKIE_SECURE=app.config["USE_TLS"],      # never sent over plain HTTP
        SESSION_COOKIE_SAMESITE="Strict",                 # not sent on cross-site requests (CSRF)
        PERMANENT_SESSION_LIFETIME=config.SESSION_ABSOLUTE,
        MAX_CONTENT_LENGTH=64 * 1024,
    )
    app.jinja_env.globals.update(
        csrf_token=lambda: session.setdefault("_csrf", secrets.token_urlsafe(32)),
        role_label=lambda r: rbac.ROLE_LABELS.get(r, r),
        has_perm=lambda p: g.get("user") is not None and rbac.has_perm(g.user["role"], p),
        step_up_amount=config.STEP_UP_AMOUNT_PKR,
        spark=spark,
        initials=initials,
        fmt=lambda n: f"{n:,}",
        short=lambda n: f"{n / 1_000_000:.1f}M" if n >= 1_000_000 else f"{n / 1000:.0f}k" if n >= 1000 else str(n),
    )

    @app.teardown_appcontext
    def close_db(_exc):
        con = g.pop("db", None)
        if con is not None:
            con.close()

    # ------------------------------------------------------------------ pipeline
    @app.before_request
    def load_session():
        g.user = None
        g.pending = None
        if request.environ.get("securevault.cookie_tampered"):
            log_event("SESSION_COOKIE_TAMPERED", target=request.path, outcome="blocked",
                      cookie_prefix=(request.cookies.get("sv_session") or "")[:24])
            flash("Your session could not be verified and has been ended. Please sign in again.", "error")
        sid = session.get("sid")
        if not sid:
            return
        row = get_db().execute(
            "SELECT s.*, u.username, u.role, u.display_name, u.customer_id, u.totp_secret_enc,"
            " u.last_totp_step, u.failed_attempts, u.locked_until, u.signing_priv_enc"
            " FROM sessions s JOIN users u ON u.id = s.user_id WHERE s.sid=?", (sid,)).fetchone()
        if row is None or row["revoked"]:
            session.clear()
            return
        now = utcnow()
        if (now - datetime.fromisoformat(row["last_seen"]) > config.SESSION_IDLE
                or now - datetime.fromisoformat(row["created_at"]) > config.SESSION_ABSOLUTE):
            g.pending = row
            log_event("SESSION_EXPIRED", target=f"session:{sid[:8]}", outcome="expired")
            g.pending = None
            end_session(sid)
            flash("Your session expired. Please sign in again.", "info")
            return
        if not hmac.compare_digest(row["ua_hash"], ua_hash()):
            g.pending = row
            log_event("SESSION_BINDING_MISMATCH", target=f"session:{sid[:8]}", outcome="blocked")
            g.pending = None
            end_session(sid)
            flash("Your session was used from a different browser and has been ended.", "error")
            return
        if row["stage"] == "active":
            g.user = row
            get_db().execute("UPDATE sessions SET last_seen=? WHERE sid=?", (iso(now), sid))
            get_db().commit()
        else:
            g.pending = row

    @app.before_request
    def csrf_protect():
        if request.method == "POST":
            sent = request.form.get("_csrf", "")
            if not sent or not hmac.compare_digest(sent, session.get("_csrf", "")):
                log_event("CSRF_REJECTED", target=request.path, outcome="blocked")
                abort(400)

    @app.after_request
    def security_headers(resp):
        resp.headers["Content-Security-Policy"] = (
            "default-src 'self'; img-src 'self' data:; style-src 'self'; script-src 'self';"
            " frame-ancestors 'none'; form-action 'self'; base-uri 'none'")
        resp.headers["X-Content-Type-Options"] = "nosniff"
        resp.headers["X-Frame-Options"] = "DENY"
        resp.headers["Referrer-Policy"] = "no-referrer"
        resp.headers["Permissions-Policy"] = "camera=(), microphone=(), geolocation=()"
        if app.config["USE_TLS"]:
            resp.headers["Strict-Transport-Security"] = "max-age=31536000"
        if g.get("user") or g.get("pending"):
            resp.headers["Cache-Control"] = "no-store"          # no PII left in browser cache
        return resp

    for code in (400, 403, 404, 405, 413, 429, 500):
        @app.errorhandler(code)
        def error_page(err, code=code):
            return render_template("error.html", code=code), code

    # ------------------------------------------------------------------ auth
    @app.route("/")
    def index():
        if g.user:
            return redirect(url_for(rbac.HOME_ENDPOINT[g.user["role"]]))
        return redirect(url_for("login"))

    @app.route("/login", methods=["GET", "POST"])
    def login():
        if g.user:
            return redirect(url_for("index"))
        if request.method == "GET":
            return render_template("login.html")

        ip = request.remote_addr or "?"
        if not rate_ok(ip):
            log_event("LOGIN_RATE_LIMITED", target="login", outcome="blocked")
            flash("Too many sign-in attempts from this network. Wait a minute and try again.", "error")
            return render_template("login.html"), 429

        username = request.form.get("username", "").strip().lower()[:64]
        password = request.form.get("password", "")
        generic = "Invalid username or password, or the account is temporarily locked."
        user = get_db().execute("SELECT * FROM users WHERE username=?", (username,)).fetchone()

        if user is None:
            auth.verify_password(auth.DUMMY_HASH, password)          # equal timing
            log_event("LOGIN_FAILED", target=f"user:{username}", outcome="failed", actor=username,
                      reason="unknown_user")
            flash(generic, "error")
            return render_template("login.html"), 401
        if is_locked(user):
            log_event("LOGIN_BLOCKED_LOCKED", target=f"user:{username}", outcome="blocked", actor=username)
            flash(generic, "error")
            return render_template("login.html"), 401
        if not auth.verify_password(user["pw_hash"], password):
            register_failure(user)
            log_event("LOGIN_FAILED", target=f"user:{username}", outcome="failed", actor=username,
                      reason="bad_password", attempt=user["failed_attempts"] + 1)
            flash(generic, "error")
            return render_template("login.html"), 401

        if auth.needs_rehash(user["pw_hash"]):              # transparent upgrade of old hashes
            get_db().execute("UPDATE users SET pw_hash=? WHERE id=?", (auth.hash_password(password), user["id"]))
        get_db().execute("UPDATE users SET failed_attempts=0, locked_until=NULL WHERE id=?", (user["id"],))
        get_db().commit()

        stage = "mfa_pending" if user["totp_enabled"] else "mfa_enroll"
        start_session(user, stage)
        log_event("LOGIN_PASSWORD_OK", target=f"user:{username}", actor=username, next_step=stage)
        return redirect(url_for("mfa" if stage == "mfa_pending" else "mfa_enroll"))

    @app.route("/mfa", methods=["GET", "POST"])
    def mfa():
        p = g.pending
        if p is None or p["stage"] != "mfa_pending":
            return redirect(url_for("login"))
        if request.method == "GET":
            return render_template("mfa.html")
        user = get_db().execute("SELECT * FROM users WHERE id=?", (p["user_id"],)).fetchone()
        if is_locked(user):
            end_session(p["sid"])
            flash("Account temporarily locked.", "error")
            return redirect(url_for("login"))
        secret = keyring().decrypt_field(user["totp_secret_enc"], f"users:{user['id']}:totp")
        ok, step = auth.verify_totp(secret, request.form.get("code", ""), user["last_totp_step"])
        if not ok:
            register_failure(user)
            log_event("MFA_FAILED", target=f"user:{user['username']}", outcome="failed")
            flash("That code is not valid (codes can only be used once).", "error")
            return render_template("mfa.html"), 401
        get_db().execute("UPDATE users SET last_totp_step=?, failed_attempts=0 WHERE id=?", (step, user["id"]))
        get_db().commit()
        end_session(p["sid"])
        start_session(user, "active")
        g.pending = None
        g.user = user
        log_event("LOGIN_SUCCESS", target=f"user:{user['username']}", mfa="totp")
        return redirect(url_for("index"))

    @app.route("/mfa/enroll", methods=["GET", "POST"])
    def mfa_enroll():
        p = g.pending
        if p is None or p["stage"] != "mfa_enroll":
            return redirect(url_for("login"))
        kr = keyring()
        if p["tmp_secret_enc"]:
            secret = kr.decrypt_field(p["tmp_secret_enc"], f"sessions:{p['sid']}:tmp")
        else:
            secret = auth.new_totp_secret()
            get_db().execute("UPDATE sessions SET tmp_secret_enc=? WHERE sid=?",
                             (kr.encrypt_field(secret, f"sessions:{p['sid']}:tmp"), p["sid"]))
            get_db().commit()
        if request.method == "POST":
            ok, step = auth.verify_totp(secret, request.form.get("code", ""), 0)
            if ok:
                get_db().execute(
                    "UPDATE users SET totp_secret_enc=?, totp_enabled=1, last_totp_step=? WHERE id=?",
                    (kr.encrypt_field(secret, f"users:{p['user_id']}:totp"), step, p["user_id"]))
                get_db().commit()
                user = get_db().execute("SELECT * FROM users WHERE id=?", (p["user_id"],)).fetchone()
                end_session(p["sid"])
                start_session(user, "active")
                g.pending = None
                g.user = user
                log_event("MFA_ENROLLED", target=f"user:{user['username']}")
                flash("Two-step sign-in is now on for your account.", "success")
                return redirect(url_for("index"))
            log_event("MFA_ENROLL_FAILED", target=f"user:{p['username']}", outcome="failed")
            flash("Code did not match. Check your phone's clock and try again.", "error")
        uri = auth.provisioning_uri(secret, p["username"])
        return render_template("mfa_enroll.html", qr=qr_data_uri(uri), secret=secret)

    @app.route("/logout", methods=["POST"])
    def logout():
        if session.get("sid"):
            log_event("LOGOUT", target="session")
            end_session(session["sid"])
        flash("You have signed out.", "info")
        return redirect(url_for("login"))

    # ------------------------------------------------------------------ customer
    @app.route("/me")
    @rbac.require("self:read")
    def customer_home():
        cid = g.user["customer_id"]                                   # ownership: only own id
        row = get_db().execute("SELECT * FROM customers WHERE id=?", (cid,)).fetchone()
        if row is None:
            abort(404)
        cust = decrypt_customer(row)
        loans = get_db().execute("SELECT * FROM loans WHERE customer_id=? ORDER BY id DESC", (cid,)).fetchall()
        log_event("CUSTOMER_DATA_VIEW", target=f"customer:{cid}", scope="self")
        hist = cust["repayment_history"]
        k = {"loans": len(loans), "pending": sum(1 for l in loans if l["status"] == "pending"),
             "approved_value": sum(l["amount"] for l in loans if l["status"] == "approved"),
             "on_time": round(100 * sum(1 for h in hist if h["status"] == "on-time") / max(len(hist), 1)),
             "hist_series": [1 if h["status"] == "on-time" else 0 for h in hist]}
        return render_template("customer_home.html", c=cust, loans=loans, k=k)

    @app.route("/me/apply", methods=["POST"])
    @rbac.require("loan:apply")
    def customer_apply():
        try:
            amount = int(request.form.get("amount", "0"))
            term = int(request.form.get("term_months", "0"))
        except ValueError:
            abort(400)
        purpose = request.form.get("purpose", "").strip()[:120]
        if not (5_000 <= amount <= 1_000_000) or term not in (3, 6, 12, 18, 24) or not purpose:
            flash("Amount must be PKR 5,000 to 1,000,000, with a term and a purpose.", "error")
            return redirect(url_for("customer_home"))
        cur = get_db().execute(
            "INSERT INTO loans (customer_id, amount, term_months, purpose, created_at) VALUES (?,?,?,?,?)",
            (g.user["customer_id"], amount, term, purpose, iso(utcnow())))
        get_db().commit()
        log_event("LOAN_APPLIED", target=f"loan:{cur.lastrowid}", amount=amount)
        flash("Application submitted. A loan officer will review it.", "success")
        return redirect(url_for("customer_home"))

    @app.route("/customer/<int:cid>")
    @rbac.require("self:read")
    def customer_other(cid):
        """Exists so the demo can show a customer trying another customer's record."""
        if cid != g.user["customer_id"]:
            log_event("ACCESS_DENIED", target=f"customer:{cid}", outcome="denied", reason="not_owner")
            abort(403)
        return redirect(url_for("customer_home"))

    # ------------------------------------------------------------------ loan officer
    @app.route("/officer")
    @rbac.require("loan:read", "customer:read_pii")
    def officer_queue():
        rows = get_db().execute("SELECT * FROM loans WHERE status='pending' ORDER BY created_at").fetchall()
        queue = []
        for r in rows:
            cust = decrypt_customer(
                get_db().execute("SELECT * FROM customers WHERE id=?", (r["customer_id"],)).fetchone())
            queue.append({"loan_id": r["id"], "amount": r["amount"], "term": r["term_months"],
                          "purpose": r["purpose"], "created_at": r["created_at"], "c": cust,
                          "dti": round(r["amount"] / max(r["term_months"], 1) / max(cust["monthly_income"], 1) * 100)})
        decided = get_db().execute(
            "SELECT * FROM loans WHERE decided_by=? ORDER BY decided_at DESC LIMIT 8", (g.user["username"],)).fetchall()
        all_decided = get_db().execute("SELECT decided_at, status, amount FROM loans WHERE status!='pending'").fetchall()
        series = day_series([r["decided_at"] for r in all_decided])
        k = {"pending": len(queue), "pending_value": sum(q["amount"] for q in queue),
             "stepup": sum(1 for q in queue if q["amount"] > config.STEP_UP_AMOUNT_PKR),
             "decided_7d": sum(series), "series": series,
             "approval_rate": round(100 * sum(1 for r in all_decided if r["status"] == "approved")
                                    / max(len(all_decided), 1)),
             "oldest_days": max(((utcnow() - datetime.fromisoformat(q["created_at"])).days for q in queue), default=0)}
        log_event("CUSTOMER_DATA_VIEW", target="officer_queue", customers=[q["c"]["id"] for q in queue])
        return render_template("officer_queue.html", queue=queue, decided=decided, k=k)

    @app.route("/officer/customer/<int:cid>")
    @rbac.require("customer:read_pii")
    def officer_customer(cid):
        row = get_db().execute("SELECT * FROM customers WHERE id=?", (cid,)).fetchone()
        if row is None:
            abort(404)
        loans = get_db().execute("SELECT * FROM loans WHERE customer_id=? ORDER BY id DESC", (cid,)).fetchall()
        log_event("CUSTOMER_DATA_VIEW", target=f"customer:{cid}", scope="full_record")
        return render_template("officer_customer.html", c=decrypt_customer(row), loans=loans)

    @app.route("/officer/search", methods=["POST"])
    @rbac.require("customer:read_pii")
    def officer_search():
        bidx = keyring().blind_index(request.form.get("cnic", ""))
        row = get_db().execute("SELECT id FROM customers WHERE national_id_bidx=?", (bidx,)).fetchone()
        log_event("CUSTOMER_SEARCH", target="cnic_lookup", found=bool(row))
        if not row:
            flash("No customer with that CNIC.", "info")
            return redirect(url_for("officer_queue"))
        return redirect(url_for("officer_customer", cid=row["id"]))

    @app.route("/officer/loan/<int:lid>/decide", methods=["POST"])
    @rbac.require("loan:decide")
    def officer_decide(lid):
        loan = get_db().execute("SELECT * FROM loans WHERE id=?", (lid,)).fetchone()
        if loan is None:
            abort(404)
        if loan["status"] != "pending":
            flash("This loan was already decided.", "error")
            return redirect(url_for("officer_queue"))
        decision = request.form.get("decision")
        reason = request.form.get("reason", "").strip()[:200]
        if decision not in ("approved", "rejected") or not reason:
            flash("Choose approve or reject and give a reason.", "error")
            return redirect(url_for("officer_queue"))

        # Step-up: large amounts need a fresh TOTP code even inside a valid session.
        if loan["amount"] > config.STEP_UP_AMOUNT_PKR:
            user = get_db().execute("SELECT * FROM users WHERE id=?", (g.user["user_id"],)).fetchone()
            secret = keyring().decrypt_field(user["totp_secret_enc"], f"users:{user['id']}:totp")
            ok, step = auth.verify_totp(secret, request.form.get("stepup_code", ""), user["last_totp_step"])
            if not ok:
                log_event("STEP_UP_FAILED", target=f"loan:{lid}", outcome="denied", amount=loan["amount"])
                flash(f"Loans above PKR {config.STEP_UP_AMOUNT_PKR:,} need a fresh authenticator code.", "error")
                return redirect(url_for("officer_queue"))
            get_db().execute("UPDATE users SET last_totp_step=? WHERE id=?", (step, user["id"]))

        priv = keyring().unwrap_signing_key(g.user["signing_priv_enc"], g.user["username"])
        decided_at = iso(utcnow())
        payload = {"loan_id": loan["id"], "customer_id": loan["customer_id"], "amount": loan["amount"],
                   "term_months": loan["term_months"], "decision": decision, "decision_reason": reason,
                   "decided_by": g.user["username"], "decided_at": decided_at}
        sig = signing.sign(priv, payload)
        pub = get_db().execute("SELECT signing_pub FROM users WHERE id=?", (g.user["user_id"],)).fetchone()[0]
        get_db().execute(
            "UPDATE loans SET status=?, decision_reason=?, decided_by=?, decided_at=?, signature=?, signer_fpr=?"
            " WHERE id=? AND status='pending'",
            (decision, reason, g.user["username"], decided_at, sig, fingerprint(pub), lid))
        get_db().commit()
        log_event("LOAN_DECISION", target=f"loan:{lid}", decision=decision, amount=loan["amount"],
                  signer=fingerprint(pub), sig_prefix=sig[:16])
        flash(f"Loan #{lid} {decision} and signed.", "success")
        return redirect(url_for("officer_queue"))

    # ------------------------------------------------------------------ auditor
    @app.route("/audit/decisions")
    @rbac.require("loan:read", "signature:verify", "customer:read_masked")
    def audit_decisions():
        rows = get_db().execute("SELECT * FROM loans WHERE status!='pending' ORDER BY decided_at DESC").fetchall()
        items, bad = [], 0
        for r in rows:
            c = decrypt_customer(get_db().execute("SELECT * FROM customers WHERE id=?", (r["customer_id"],)).fetchone(),
                                 full=False)
            valid = verify_loan_signature(r)
            bad += 0 if valid else 1
            items.append({"l": r, "c": c, "valid": valid})
        if bad:
            log_event("SIGNATURE_VERIFICATION_FAILED", target="loans", outcome="detected", count=bad)
        log_event("AUDIT_DECISIONS_VIEW", target="loans", decisions=len(items), invalid=bad)
        series = day_series([r["decided_at"] for r in rows])
        approved = [r for r in rows if r["status"] == "approved"]
        k = {"total": len(rows), "verified": len(rows) - bad, "series": series,
             "approved_value": sum(r["amount"] for r in approved),
             "approval_rate": round(100 * len(approved) / max(len(rows), 1)),
             "officers": len({r["decided_by"] for r in rows}),
             "break_glass": get_db().execute(
                 "SELECT COUNT(*) FROM audit_log WHERE action='PII_BREAK_GLASS'").fetchone()[0]}
        return render_template("audit_decisions.html", items=items, bad=bad, k=k)

    @app.route("/audit/log")
    @rbac.require("audit:read", "audit:verify")
    def audit_log():
        result = audit.verify_chain(get_db(), keyring())
        rows = get_db().execute("SELECT * FROM audit_log ORDER BY id DESC LIMIT 150").fetchall()
        log_event("AUDIT_LOG_VIEW", target="audit_log", chain_ok=result["ok"])
        allrows = get_db().execute("SELECT ts, outcome, action FROM audit_log").fetchall()
        sec = [r["ts"] for r in allrows if r["outcome"] in SECURITY_OUTCOMES]
        k = {"total": len(allrows), "series": day_series([r["ts"] for r in allrows]),
             "sec_series": day_series(sec), "sec_7d": sum(day_series(sec)),
             "views": sum(1 for r in allrows if r["action"] == "CUSTOMER_DATA_VIEW"),
             "break_glass": sum(1 for r in allrows if r["action"] == "PII_BREAK_GLASS")}
        return render_template("audit_log.html", rows=rows, result=result, k=k)

    @app.route("/audit/export.csv")
    @rbac.require("audit:read")
    def audit_export():
        buf = io.StringIO()
        w = csv.writer(buf)
        w.writerow(["id", "ts", "actor", "role", "action", "target", "outcome", "details", "prev_hash", "hash"])
        for r in get_db().execute("SELECT * FROM audit_log ORDER BY id"):
            w.writerow([r[k] for k in ("id", "ts", "actor", "role", "action", "target", "outcome", "details",
                                       "prev_hash", "hash")])
        log_event("AUDIT_EXPORT", target="audit_log")
        return Response(buf.getvalue(), mimetype="text/csv",
                        headers={"Content-Disposition": "attachment; filename=securevault_audit.csv"})

    @app.route("/audit/customer/<int:cid>/reveal", methods=["POST"])
    @rbac.require("pii:break_glass")
    def audit_reveal(cid):
        """Break-glass: an auditor sees full PII for one record, with a written,
        logged justification. Confidentiality by default, auditability on demand."""
        justification = request.form.get("justification", "").strip()
        if len(justification) < 15:
            flash("A break-glass reveal needs a written justification (15+ characters).", "error")
            return redirect(url_for("audit_decisions"))
        row = get_db().execute("SELECT * FROM customers WHERE id=?", (cid,)).fetchone()
        if row is None:
            abort(404)
        log_event("PII_BREAK_GLASS", target=f"customer:{cid}", outcome="granted", justification=justification[:200])
        return render_template("audit_reveal.html", c=decrypt_customer(row), justification=justification)

    # ------------------------------------------------------------------ IT ops
    @app.route("/admin")
    @rbac.require("user:manage", "system:health")
    def admin_users():
        users = get_db().execute(
            "SELECT id, username, display_name, role, totp_enabled, failed_attempts, locked_until FROM users"
            " ORDER BY role, username").fetchall()
        chain = audit.verify_chain(get_db(), keyring())
        sessions_active = get_db().execute("SELECT COUNT(*) FROM sessions WHERE revoked=0").fetchone()[0]
        recent_alerts = get_db().execute(
            "SELECT * FROM audit_log WHERE outcome IN ('blocked','locked','detected','denied') ORDER BY id DESC LIMIT 12"
        ).fetchall()
        log_event("ADMIN_VIEW", target="users")
        sec = [r["ts"] for r in get_db().execute(
            "SELECT ts FROM audit_log WHERE outcome IN ('blocked','denied','locked','detected','failed')")]
        k = {"users": len(users), "mfa": sum(1 for u in users if u["totp_enabled"]),
             "locked": sum(1 for u in users if u["locked_until"] and
                           datetime.fromisoformat(u["locked_until"]) > utcnow()),
             "sec_series": day_series(sec), "sec_7d": sum(day_series(sec))}
        return render_template("admin.html", users=users, chain=chain, sessions_active=sessions_active, k=k,
                               alerts=recent_alerts, is_locked=lambda u: bool(u["locked_until"]) and
                               datetime.fromisoformat(u["locked_until"]) > utcnow())

    @app.route("/admin/user/<int:uid>/unlock", methods=["POST"])
    @rbac.require("user:manage")
    def admin_unlock(uid):
        get_db().execute("UPDATE users SET failed_attempts=0, locked_until=NULL WHERE id=?", (uid,))
        get_db().commit()
        log_event("ACCOUNT_UNLOCKED", target=f"user_id:{uid}")
        flash("Account unlocked.", "success")
        return redirect(url_for("admin_users"))

    @app.route("/admin/user/<int:uid>/revoke", methods=["POST"])
    @rbac.require("user:manage")
    def admin_revoke(uid):
        get_db().execute("UPDATE sessions SET revoked=1 WHERE user_id=?", (uid,))
        get_db().commit()
        log_event("SESSIONS_REVOKED", target=f"user_id:{uid}")
        flash("All sessions for that user were ended.", "success")
        return redirect(url_for("admin_users"))

    return app
