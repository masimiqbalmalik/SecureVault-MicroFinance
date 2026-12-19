# SecureVault — Presentation Handoff

Everything you need to build and give the talk. You write the slides; this is the source material.

**Team:** Muhammad Asim Iqbal (SP25-BAI-039) · Abdul Rehman (SP25-BAI-002) · Husnain Abbas (SP25-BAI-020)
**Course:** CSC232 Information Security — Final Lab Project, Fall 2026 · **Project:** SecureVault Micro-Finance

---

## 1. The 30-second pitch

A small internal web app for a micro-finance office (login, customer records, loan approval) on a 3-machine
network, built so that **every one of the seven required controls is real, demonstrated, and survives an attack** —
not just described. The theme: *fast for staff, hard for attackers, and every action is provable after the fact.*

---

## 2. One slide per task (what to claim, and the proof to show)

| # | Task | Claim to make | Proof on the slide |
|---|------|---------------|--------------------|
| 1 | Auth & credentials | Argon2id hashing + mandatory TOTP + lockout | `term` crack demo; `web_` login + MFA shots |
| 2 | Data protection | AES-256-GCM per field; one master key → sub-keys; encrypted-search | `term` crypto demo (key gen → encrypt → decrypt) |
| 3 | Integrity & session | Ed25519-signed decisions; HMAC hash-chain audit log; tamper-evident cookie | auditor "valid/invalid" + cookie-tamper shots |
| 4 | Access control | RBAC, 4 roles + ownership; auditor sees masked PII (break-glass logged) | 403 denial shot; auditor masked view |
| 5 | Network/endpoint | Firewall + hardening + **live** ARP-spoof detection | `term_18/19/20` live lab shots |
| 6 | Phishing | Consented exercise vs our own team | results table (below) + debrief page |
| 7 | Top-3 threats | Stolen password / insider DB edit / LAN interception, each mitigated | the threat table |

---

## 3. Real numbers to quote (all measured on our hardware — don't round away the story)

- **Password cracking:** MD5 cracked in **under 1 ms**; Argon2id (m=19 MiB, t=2) ~**25–40 ms** per guess — 429 guesses took **9–18 s**. Stolen password + 5 wrong TOTP codes → **account locked**.
- **Crypto throughput:** AES-256-GCM ~**1.4 GB/s**; Ed25519 sign **0.032 ms**; RSA-3072 sign 2.08 ms (why we chose Ed25519).
- **Live ARP lab (isolated Docker, real `arpspoof`):** **1 CRITICAL** (first spoofed packet) + **1 ALERT** (unsolicited flood), cache poisoned then **held by the static pin**, **0 false alerts**. Offline pcap run: 2 CRITICAL + 2 ALERT + 1 INFO (printer), 0 false.
- **Sniffing:** password **readable** on plain HTTP; **only ciphertext** on TLS 8443 (entropy 7.94 bits/byte).
- **Phishing exercise (n=3, consented, self-run):** **click 100% · submit 100% · report 0%.** → the point: a submitted password is stopped by mandatory TOTP; the 0% report rate is why we recommend a one-click "Report phishing" button.
- **Hardening audit (real laptop, read-only):** 11 PASS / 3 WARN / 0 FAIL.
- **Testing:** browser end-to-end **70/70** checks; unit/integration **36/36**.
- **Forged email checker:** risk score 21 → classified **PHISHING**.

---

## 4. The money slide: the failure case (examiners love this)

Show that the system **fails safe and gets caught**:
1. `python scripts\attack_tamper_db.py` — triggers block direct edits (3 PREVENTED).
2. Drop the triggers (insider with DB rights) and edit a loan — now refresh the auditor:
   the loan shows **INVALID** (signature mismatch) and the audit trail shows **BROKEN** (hash chain).
3. `--restore` + `verify_integrity.py` → all checks pass again.
*Line to say:* "A privileged insider can bypass the database guards — but the signatures and the hash chain mean
they cannot do it **silently**. Detection, not just prevention."

---

## 5. Live demo (≈12 min) — full run sheet is `docs\DEMO_SCRIPT.md`

Before class:
```powershell
cd D:\Projects\SecureVault
.\.venv\Scripts\python scripts\setup.py --reset
.\.venv\Scripts\python run.py            # serves https://127.0.0.1:8443
```
- Demo accounts and their one-time-code secrets/Q= `instance\demo_credentials.json` and `instance\totp_*.png` (created by setup; **not** in the zip). Roles: `officer.amna`, `officer.bilal`, `auditor.sara`, `itops.hamza`, `cust.ayesha`, `cust.usman`.
- Open Edge at `https://127.0.0.1:8443` (accept the lab-CA certificate once).
- For the live ARP bit, if Docker is running: `bash network\docker\run_live_lab.sh` (or just show `term_18/19/20`).
- **If anything fails live, open the matching file in `screenshots\`** — every step has one, so you're never stuck.

---

## 6. Likely questions (and the honest answer)

- **"Why TOTP on every account, not just officers?"** One phished password = full takeover; the phishing result (100% submit) is our own evidence. Next step: FIDO2/WebAuthn keys, which phishing pages can't relay.
- **"The phishing n is tiny / everyone fell for it."** Correct — it's indicative, self-run, informed-consent biased, no independent facilitator. The value is that it proves the kit and shows the design limits the damage (TOTP) and that reporting is the gap to close.
- **"ARP detection on a capture isn't real."** We also ran it **live**: real `arpspoof` on an isolated Docker network, CRITICAL on the first packet — see `term_18`.
- **"An insider DBA can still change data."** Yes — and the signatures + hash chain make it **detectable**; the audit log stores IDs only, so it can't be quietly rewritten to match.
- **"Why Argon2id over bcrypt/PBKDF2? Why Ed25519 over RSA?"** Memory-hard vs GPU cracking; Ed25519 is ~65× faster to sign than RSA-3072 at equal security — numbers in §3.
- **"What did you deliberately not defend?"** Volumetric DDoS (internal app), a fully compromised OS/root, supply-chain of dependencies — listed with reasoning in the Design Note §9.

---

## 7. What's in the submission (`dist\SecureVault_Submission.zip`)

- **Design Note** (4 pp), **Threat Table**, **Phishing Report** (real results), **Consent Form**, **E2E Test Report** (70/70 + live-lab shots), **Presentation** — all as PDF (+ source docx/pptx).
- Commented code (`app\`, `scripts\`, `network\`, `phishing\`), 60+ screenshots, results/logs.
- Excluded on purpose: keys, instance DB, real participant names/tokens, raw click log.

Suggested slide order: Title → Threat model/stakeholders → one slide per task (1–7) → **failure case** → Testing & results → Limitations/next steps → Q&A. ~12–14 slides.
