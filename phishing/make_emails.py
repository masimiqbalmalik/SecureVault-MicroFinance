"""Write one ready-to-send email per consented participant.

    python phishing/make_emails.py

Creates results/outbox/P1.eml, P2.eml ... Double-click one: Outlook opens it as an
unsent draft (X-Unsent header) with the participant's personal link in place. Press Send.
Gmail users: open the matching .html file, copy everything, and paste it into a new email.
"""
import csv
from email.message import EmailMessage
from pathlib import Path

HERE = Path(__file__).parent
OUT = HERE.parent / "results" / "outbox"
BASE_FILE = HERE.parent / "results" / "phish_base_url.txt"

base = BASE_FILE.read_text().strip() if BASE_FILE.exists() else "http://192.168.56.10:8081"
template = (HERE / "email_template.html").read_text(encoding="utf-8")
OUT.mkdir(parents=True, exist_ok=True)
made = 0
for r in csv.DictReader((HERE / "participants.csv").open(encoding="utf-8-sig")):
    if r["consent_signed"].strip().upper() != "Y" or not r["token"]:
        print(f"{r['participant_id']}: skipped (no signed consent or no link yet)")
        continue
    html = template.replace("{{LINK}}", f"{base}/t/{r['token']}")
    msg = EmailMessage()
    msg["To"] = r["email"]
    msg["Subject"] = "[Action required] Your two-step verification expires today"
    msg["X-Unsent"] = "1"
    msg.set_content("Please view this message in an HTML-capable mail client.")
    msg.add_alternative(html, subtype="html")
    (OUT / f"{r['participant_id']}.eml").write_bytes(bytes(msg))
    (OUT / f"{r['participant_id']}.html").write_text(html, encoding="utf-8")
    print(f"{r['participant_id']}: {r['email']}  ->  {OUT / (r['participant_id'] + '.eml')}")
    made += 1
print(f"\n{made} email(s) ready in {OUT}")
