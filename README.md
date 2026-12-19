# SecureVault Micro-Finance: CSC232 Final Lab Project

A security design for a small micro-loan web app, implemented end to end: authentication, encryption, integrity,
access control, network defence, a phishing-awareness kit, and a threat review.

## Quick start (Windows, Python 3.12)
```powershell
cd D:\Projects\SecureVault
python -m venv .venv
.\.venv\Scripts\python -m pip install -r requirements.txt
.\.venv\Scripts\python scripts\setup.py            # keys, TLS certs, encrypted DB, demo accounts
.\.venv\Scripts\python run.py                      # https://127.0.0.1:8443
```
Demo logins are printed by `setup.py` and saved to `instance/demo_credentials.json`.
Each account's authenticator QR code is in `instance/totp_<user>.png`; scan it with Google or Microsoft Authenticator.

| User | Role | What to show |
|---|---|---|
| officer.amna / officer.bilal | Loan officer | queue, one-click decisions, step-up above PKR 250k |
| auditor.sara | Compliance auditor | signature check, masked PII, break-glass, audit trail, CSV export |
| itops.hamza | IT operations | unlock accounts, end sessions, chain status, no PII |
| cust.ayesha | Customer | own record and loans, apply |
| cust.usman | Customer | first sign-in forces authenticator enrolment |

## Run every demonstration and re-take all screenshots
```powershell
.\.venv\Scripts\python scripts\run_all_demos.py    # about 4 minutes; writes screenshots\ and results\
.\.venv\Scripts\python docs\build_docs.py          # rebuilds the design note, report and slides from results\
```

## Where each requirement lives
| Brief item | Code / config | Evidence |
|---|---|---|
| 1 Authentication | `app/auth.py`, `app/web.py` (login, mfa, lockout) | `tests/`, `web_01`–`web_03`, `web_13`, `web_14`, `term_05` |
| 2 Data protection | `app/crypto_utils.py`, `run.py` (TLS), `scripts/setup.py` (keys, CA) | `scripts/demo_crypto.py`, `term_03`, `term_12` |
| 3 Integrity & sessions | `app/signing.py`, `app/audit.py`, session interface in `app/web.py` | `term_06`, `term_08`, `web_12`, `web_21`–`web_24` |
| 4 Access control | `app/rbac.py` + ownership checks in views | RBAC matrix test, `web_08`, `web_10`, `web_11`, `web_16`, `web_20` |
| 5 Network & endpoint | `network/` (firewall, hardening, `arp_guard.py`, pcap tools) | `term_10`–`term_16`, `network/LIVE_LAB.md` |
| 6 Human layer | `phishing/` (consent, email, landing server, report, header check) | `phish_01`–`phish_03`, `term_17`, report docx |
| 7 Threat review | `docs/SecureVault_Threat_Mitigation_Table.docx`, design note §10 | |
| Trade-offs, benchmark | `scripts/benchmark.py` → `results/benchmark.json` | `term_04` |

## Deliverables (docs/)
- `SecureVault_Design_Note.docx/.pdf`: the design note (3 pages)
- `SecureVault_Threat_Mitigation_Table.docx/.pdf`
- `SecureVault_Phishing_Exercise_Report.docx/.pdf`: **fill in the results after running the real exercise**
- `SecureVault_Consent_Form.docx/.pdf`: print it and have each participant sign it before the exercise
- `SecureVault_Presentation.pptx/.pdf`
- `DEMO_SCRIPT.md`: the order of the live demonstration

Never commit `keys/` or `instance/` (see `.gitignore`).
