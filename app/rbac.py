"""Access control: RBAC (role -> permissions) plus ownership checks (ABAC).

Model choice: Role-Based Access Control. With four clearly defined job
functions, RBAC maps one-to-one to the stakeholders and is easy to audit.
  * DAC was rejected: record owners (officers) could re-share customer data.
  * Pure MAC was rejected: classification labels on 500 records is heavy
    admin work for a 5-person team; we borrow MAC's idea only for PII
    (auditors get masked PII unless they invoke a logged break-glass).
Ownership rules ("a customer sees only their own record") are attribute checks
on top of RBAC, so the scheme is a small RBAC + ABAC hybrid.
"""
from __future__ import annotations

from functools import wraps

from flask import abort, g, redirect, request, url_for

PERMISSIONS: dict[str, set[str]] = {
    # Customers: only their own data (ownership enforced in the views).
    "customer": {"self:read", "loan:apply"},
    # Loan officers: full customer records + decisions. Cannot read the audit log,
    # so they cannot see (or learn how to hide) what is recorded about them.
    "loan_officer": {"customer:read", "customer:read_pii", "loan:read", "loan:decide"},
    # Auditors: every decision and every access event, PII masked by default.
    # Read-only: no permission changes any business data.
    "auditor": {"customer:read_masked", "loan:read", "audit:read", "audit:verify",
                "signature:verify", "pii:break_glass"},
    # IT operations: accounts and system health, never customer PII.
    "it_admin": {"user:manage", "audit:verify", "system:health"},
}

ROLE_LABELS = {
    "customer": "Customer",
    "loan_officer": "Loan officer",
    "auditor": "Compliance auditor",
    "it_admin": "IT operations",
}

HOME_ENDPOINT = {
    "customer": "customer_home",
    "loan_officer": "officer_queue",
    "auditor": "audit_decisions",
    "it_admin": "admin_users",
}


def has_perm(role: str | None, perm: str) -> bool:
    return bool(role) and perm in PERMISSIONS.get(role, set())


def require(*perms: str):
    """Decorator: user must be fully logged in (password + MFA) and hold every permission."""
    def decorator(view):
        @wraps(view)
        def wrapped(*args, **kwargs):
            if g.get("user") is None:
                return redirect(url_for("login", next=request.path))
            missing = [p for p in perms if not has_perm(g.user["role"], p)]
            if missing:
                from .web import log_event   # local import avoids a cycle
                log_event("ACCESS_DENIED", target=request.path, outcome="denied", missing=missing)
                abort(403)
            return view(*args, **kwargs)
        return wrapped
    return decorator
