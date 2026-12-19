"""Landing server for the consented phishing exercise (lab network only).

    python phishing/phish_server.py --host 0.0.0.0 --port 8081

Records only: token, event (clicked / submitted), time. No IP, no user agent,
no form contents. The password input has no `name`, so browsers never send it.
Unknown tokens get a 404, so the page is useless to anyone outside the exercise.
"""
import argparse
import csv
import json
import time
from pathlib import Path

from flask import Flask, abort, redirect, render_template_string

HERE = Path(__file__).parent
EVENTS = HERE.parent / "results" / "phishing_events.jsonl"
app = Flask(__name__)


def valid_tokens():
    with (HERE / "participants.csv").open(encoding="utf-8-sig") as f:
        return {r["token"] for r in csv.DictReader(f) if r["token"] and r["consent_signed"].upper() == "Y"}


def record(token, event):
    EVENTS.parent.mkdir(exist_ok=True)
    with EVENTS.open("a") as f:
        f.write(json.dumps({"token": token, "event": event, "ts": int(time.time())}) + "\n")


LANDING = """<!doctype html><html><head><meta charset="utf-8"><title>SecureVault - Device re-registration</title>
<style>body{font-family:Segoe UI,Arial;background:#f5f7fa;margin:0}.top{background:#14213d;color:#fff;padding:12px 26px;font-weight:600}
.c{max-width:380px;margin:60px auto;background:#fff;border:1px solid #e3e8ef;border-radius:10px;padding:22px}
input{width:100%;padding:9px;margin:6px 0 12px;border:1px solid #cdd5e0;border-radius:7px;box-sizing:border-box}
button{width:100%;padding:10px;background:#0f6e5c;color:#fff;border:0;border-radius:7px;font-weight:600}</style></head>
<body><div class="top">SecureVault Micro-Finance</div><div class="c"><h2>Re-register your device</h2>
<p style="color:#5c6b80;font-size:14px">Sign in to keep two-step verification active.</p>
<form method="post" action="/t/{{t}}/submit">
<label>Username<input autocomplete="off"></label>
<label>Password<input type="password" autocomplete="off"></label>
<button>Continue</button></form></div></body></html>"""


@app.route("/t/<token>")
def click(token):
    if token not in valid_tokens():
        abort(404)
    record(token, "clicked")
    return render_template_string(LANDING, t=token)


@app.route("/t/<token>/submit", methods=["POST"])
def submit(token):
    if token not in valid_tokens():
        abort(404)
    record(token, "submitted")              # only the fact of submitting; no field values exist to store
    return redirect("/debrief")


@app.route("/preview")
def preview():
    """Facilitator preview for the report/slides. Records nothing."""
    return render_template_string(LANDING.replace("/t/{{t}}/submit", "/debrief"), t="preview")


@app.route("/debrief", methods=["GET", "POST"])
def debrief():
    return (HERE / "email_redflags.html").read_text(encoding="utf-8")


if __name__ == "__main__":
    ap = argparse.ArgumentParser()
    ap.add_argument("--host", default="127.0.0.1")
    ap.add_argument("--port", type=int, default=8081)
    a = ap.parse_args()
    app.run(host=a.host, port=a.port)
