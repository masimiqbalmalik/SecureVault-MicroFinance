# Live demonstration run sheet (about 12 minutes)

Before class: `python scripts\setup.py --reset`, `python run.py`, phones enrolled with `instance\totp_*.png`,
two terminals open in `D:\Projects\SecureVault`, Edge at https://127.0.0.1:8443.

| # | Time | Do | Say (one line) |
|---|---|---|---|
| 1 | 1:00 | Sign in as **officer.amna**: password, then the code from the phone | "A password alone gets you nowhere; every role needs a second factor." |
| 2 | 1:30 | Approve a small loan in one click; try a > 250k loan without a code | "Routine loans stay fast; large ones ask for a fresh code. Every decision is signed." |
| 3 | 0:30 | Open a customer, then type `/audit/log` in the address bar → 403 | "Officers see PII, every view is logged, and they can't read the log about themselves." |
| 4 | 1:30 | Sign in as **auditor.sara**: Decisions (all valid, masked), Reveal with a case reference, Audit trail (chain intact) | "Compliance sees every decision, not identities, unless they justify a reveal, which is also logged." |
| 5 | 1:00 | Terminal: `python scripts\attack_password_crack.py` | "MD5 falls in under a millisecond; Argon2id is 50,000× slower; and even the real password is stopped by TOTP." |
| 6 | 1:00 | Terminal: `python scripts\attack_cookie_tamper.py` | "Edited or forged cookies are rejected and logged; a stolen cookie fails in another browser." |
| 7 | 2:00 | Terminal: `python scripts\attack_tamper_db.py`, then refresh the auditor's Decisions and Audit trail | "Triggers block the edit; a DB admin can bypass them, but signatures and the hash chain catch it." |
| 8 | 0:30 | `python scripts\attack_tamper_db.py --restore` then `python scripts\verify_integrity.py` | "Restored from backup; all checks pass again." |
| 9 | 1:30 | `python network\arp_guard.py --pcap results\lab_capture.pcap` and `python network\sniff_inspect.py results\lab_capture.pcap` (or the live Kali attack from LIVE_LAB.md) | "Spoofing the server is CRITICAL on the first packet; a printer's one-off change is only INFO." |
| 10 | 1:00 | `python phishing\header_check.py phishing\sample_exercise_email.eml`, then show the debrief page | "Our own consented exercise, and a checker that flags the forged email." |
| 11 | 0:30 | Sign in as **itops.hamza**: the locked account from step 5, Unlock | "IT runs accounts and health but cannot open a customer record." |

If anything fails live, show the matching screenshot in `screenshots\` (the file names follow these steps).
