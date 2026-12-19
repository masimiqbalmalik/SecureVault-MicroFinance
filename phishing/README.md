# Phishing-awareness exercise kit (consented, lab-only)

**Scope:** only the members of our own project team who have signed `consent_form.md`.
Never real customers, never real organisations, never anyone who has not agreed.
Everything runs inside the 3-machine lab network.

## Rules of engagement
1. Every participant signs the consent form **before** the exercise window is set. They agree to "receive a simulated phishing email at some point in the next 7 days", but not the exact day or pretext, so the test stays realistic.
2. The landing page **never collects passwords**. The password box has no `name` attribute, so the browser never sends what is typed. The server only records *that* a submit happened.
3. Facilitator (not a participant) keeps the token-to-name map in `participants.csv` on the lab server only. It is deleted after the report is written; the report uses P1/P2/P3.
4. Anyone can opt out at any time by emailing the facilitator. Their data is removed.
5. Debrief within 24 hours: every participant sees the red-flag walkthrough (`email_redflags.html`).
6. No grades, names or "who clicked" are shared with the class, only aggregate numbers.

## Steps (short version)
1. Print `docs/SecureVault_Consent_Form.pdf`; each teammate signs it. Put their email and `Y` in `participants.csv`.
2. `.\phishing\run_exercise.ps1 -Start -BaseUrl http://<this-PC-IP>:8081`: creates the links and the ready-to-send
   drafts in `results\outbox\` and starts the landing server. Send the drafts on a day the participants don't know in advance.
3. During the window, set `reported = Y` for anyone who forwards the email to you.
4. `.\phishing\run_exercise.ps1 -Finish`: tallies the results, fills the report and rebuilds the submission zip.
   Then write section 5 of the report in your own words and run `-Finish` again.

## Steps (manual, same thing)
```powershell
# 1. Fill participants.csv (consent_signed = Y only after the signed form is received)
python phishing/generate_links.py --base http://192.168.56.10:8081      # refuses anyone without consent
# 2. Start the landing server on the lab server
python phishing/phish_server.py --host 0.0.0.0 --port 8081
# 3. Send email_template.html from the lab mail account to each participant, with their own link
# 4. Participants who spot it forward it to the "security" mailbox -> facilitator marks reported=Y in participants.csv
# 5. After the window closes
python phishing/report_results.py            # -> results/phishing_results.json, used by docs/build_docs.py
# 6. Forged-email detection demo (adverse condition)
python phishing/header_check.py phishing/sample_exercise_email.eml
```
