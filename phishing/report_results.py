"""Aggregate the exercise into anonymous numbers for the report.

    python phishing/report_results.py   -> prints table, writes results/phishing_results.json
"""
import csv
import json
from pathlib import Path

HERE = Path(__file__).parent
EVENTS = HERE.parent / "results" / "phishing_events.jsonl"
OUT = HERE.parent / "results" / "phishing_results.json"

people = [r for r in csv.DictReader((HERE / "participants.csv").open(encoding="utf-8-sig"))
          if r["consent_signed"].upper() == "Y" and r["token"]]
events = [json.loads(line) for line in EVENTS.read_text().splitlines()] if EVENTS.exists() else []

rows = []
for p in people:
    ev = [e for e in events if e["token"] == p["token"]]
    first = lambda kind: min((e["ts"] for e in ev if e["event"] == kind), default=None)  # noqa: E731
    rows.append({"participant": p["participant_id"], "clicked": first("clicked") is not None,
                 "submitted": first("submitted") is not None, "reported": p["reported"].upper() == "Y",
                 "seconds_click_to_submit": (first("submitted") - first("clicked"))
                 if first("submitted") and first("clicked") else None})

n = len(rows)
summary = {"participants": n,
           "clicked": sum(r["clicked"] for r in rows),
           "submitted": sum(r["submitted"] for r in rows),
           "reported": sum(r["reported"] for r in rows),
           "rows": rows}
OUT.parent.mkdir(exist_ok=True)
OUT.write_text(json.dumps(summary, indent=2))

print(f"{'Participant':<12}{'Clicked':<10}{'Submitted':<11}{'Reported':<10}")
for r in rows:
    print(f"{r['participant']:<12}{'yes' if r['clicked'] else 'no':<10}{'yes' if r['submitted'] else 'no':<11}"
          f"{'yes' if r['reported'] else 'no':<10}")
if n:
    print(f"\nClick rate {summary['clicked'] / n:.0%} | submit rate {summary['submitted'] / n:.0%} | "
          f"report rate {summary['reported'] / n:.0%}  (n={n})")
else:
    print("No consented participants with tokens yet. Run generate_links.py after consent forms are signed.")
print(f"Saved {OUT}")
