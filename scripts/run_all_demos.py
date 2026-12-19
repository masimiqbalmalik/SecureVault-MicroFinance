"""Run every demonstration end to end and save screenshots of each.

    python scripts/run_all_demos.py

Order: fresh setup -> tests -> crypto demo -> benchmark -> password attack ->
live server -> cookie attack -> browser walkthrough -> DB tampering + detection
-> restore -> network attack detection -> firewall/hardening -> phishing kit.
Terminal outputs go to screenshots/term_*.png and results/*.txt.
"""
import subprocess
import sys
import time
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(ROOT / "scripts"))
from render_terminal import render  # noqa: E402

PY = sys.executable
SS = ROOT / "screenshots"
RES = ROOT / "results"
PS = ["powershell", "-NoProfile", "-ExecutionPolicy", "Bypass", "-File"]


def step(name, display_cmd, argv, title="Windows PowerShell", max_lines=70, split=None):
    print(f"== {name}: {display_cmd}")
    r = subprocess.run(argv, cwd=ROOT, capture_output=True, text=True, encoding="utf-8", errors="replace",
                       env={**__import__("os").environ, "PYTHONIOENCODING": "utf-8", "COLUMNS": "160"})
    out = (r.stdout + r.stderr).strip()
    (RES / f"{name}.txt").write_text(out, encoding="utf-8")
    if split:                                     # long outputs -> several images
        lines = out.splitlines()
        for i in range(0, len(lines), split):
            render(display_cmd + (f"   (part {i // split + 1})" if i else ""), "\n".join(lines[i:i + split]),
                   SS / f"term_{name}_{i // split + 1}.png", title, max_lines=split + 2)
    else:
        render(display_cmd, out, SS / f"term_{name}.png", title, max_lines=max_lines)
    return r


def start(argv, log):
    return subprocess.Popen(argv, cwd=ROOT, stdout=open(RES / log, "w"), stderr=subprocess.STDOUT)


SS.mkdir(exist_ok=True)
RES.mkdir(exist_ok=True)
for old in SS.glob("*.png"):
    old.unlink()
(RES / "arp_alerts.jsonl").unlink(missing_ok=True)

step("01_setup", "python scripts\\setup.py --reset", [PY, "scripts/setup.py", "--reset"])
step("02_tests", "python -m pytest -v tests", [PY, "-m", "pytest", "-v", "-p", "no:cacheprovider", "tests"], split=46)
step("03_crypto_demo", "python scripts\\demo_crypto.py", [PY, "scripts/demo_crypto.py"], split=52)
step("04_benchmark", "python scripts\\benchmark.py", [PY, "scripts/benchmark.py"])
step("05_password_crack", "python scripts\\attack_password_crack.py", [PY, "scripts/attack_password_crack.py"])

server = start([PY, "run.py"], "server.log")
time.sleep(4)
try:
    step("06_cookie_tamper", "python scripts\\attack_cookie_tamper.py", [PY, "scripts/attack_cookie_tamper.py"])
    subprocess.run([PY, "scripts/capture_browser.py", "clean"], cwd=ROOT, check=True)
    step("07_integrity_clean", "python scripts\\verify_integrity.py", [PY, "scripts/verify_integrity.py"])
    step("08_db_tamper", "python scripts\\attack_tamper_db.py", [PY, "scripts/attack_tamper_db.py"])
    subprocess.run([PY, "scripts/capture_browser.py", "tampered"], cwd=ROOT, check=True)
    step("09_restore", "python scripts\\attack_tamper_db.py --restore; python scripts\\verify_integrity.py",
         ["cmd", "/c", f'"{PY}" scripts\\attack_tamper_db.py --restore && "{PY}" scripts\\verify_integrity.py'])
finally:
    server.terminate()

step("10_make_pcap", "python network\\make_lab_pcap.py", [PY, "network/make_lab_pcap.py"])
step("11_arp_detect", "python network\\arp_guard.py --pcap results\\lab_capture.pcap",
     [PY, "network/arp_guard.py", "--pcap", "results/lab_capture.pcap", "--no-color"])
step("12_sniff", "python network\\sniff_inspect.py results\\lab_capture.pcap",
     [PY, "network/sniff_inspect.py", "results/lab_capture.pcap"])
step("13_firewall_server", ".\\network\\firewall_server.ps1", PS + ["network/firewall_server.ps1"])
step("14_firewall_workstation", ".\\network\\firewall_workstation.ps1", PS + ["network/firewall_workstation.ps1"])
step("15_harden_audit", ".\\network\\harden_audit.ps1", PS + ["network/harden_audit.ps1"])
step("16_harden_windows", ".\\network\\harden_windows.ps1", PS + ["network/harden_windows.ps1"])
step("17_header_check", "python phishing\\header_check.py phishing\\sample_exercise_email.eml",
     [PY, "phishing/header_check.py", "phishing/sample_exercise_email.eml"])

phish = start([PY, "phishing/phish_server.py"], "phish_server.log")
time.sleep(3)
try:
    subprocess.run([PY, "scripts/capture_browser.py", "phishing"], cwd=ROOT, check=True)
finally:
    phish.terminate()

print(f"\nDone: {len(list(SS.glob('*.png')))} screenshots in {SS}")
