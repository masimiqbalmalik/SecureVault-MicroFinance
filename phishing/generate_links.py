"""Create one random tracking token per CONSENTED participant.

    python phishing/generate_links.py --base http://192.168.56.10:8081

Refuses to create a link for anyone whose consent_signed is not 'Y'.
"""
import argparse
import csv
import secrets
from pathlib import Path

CSV = Path(__file__).with_name("participants.csv")
ap = argparse.ArgumentParser()
ap.add_argument("--base", required=True)
base = ap.parse_args().base.rstrip("/")

rows = list(csv.DictReader(CSV.open(encoding="utf-8-sig")))
for r in rows:
    if r["consent_signed"].strip().upper() != "Y" or not r["email"].strip():
        print(f"{r['participant_id']}: SKIPPED (no signed consent / no email). No link created.")
        r["token"] = ""
        continue
    r["token"] = r["token"] or secrets.token_urlsafe(9)
    print(f"{r['participant_id']}: {r['email']:<30} {base}/t/{r['token']}")
with CSV.open("w", newline="", encoding="utf-8") as f:
    w = csv.DictWriter(f, fieldnames=rows[0].keys())
    w.writeheader()
    w.writerows(rows)
