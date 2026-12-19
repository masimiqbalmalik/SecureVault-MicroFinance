"""Build dist/SecureVault_Submission.zip: code, config, documents (docx + pdf), screenshots, results.

    python scripts/package_submission.py

Excludes secrets and local state: keys/, instance/, .venv/, participant names, raw click logs.
Converts the Word/PowerPoint files to PDF first when Microsoft Office is installed.
"""
import subprocess
import sys
import zipfile
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
DIST = ROOT / "dist"
EXCLUDE_DIRS = {".venv", "keys", "instance", "dist", "__pycache__", ".pytest_cache", "outbox"}
EXCLUDE_FILES = {"participants.csv", "phishing_events.jsonl", "totp_used_steps.json", "server.log",
                 "phish_server.log", "phish_base_url.txt"}

PDF_PS = r"""
$d = '{docs}'
$w = New-Object -ComObject Word.Application; $w.Visible = $false
Get-ChildItem $d -Filter *.docx | ForEach-Object {{ $doc = $w.Documents.Open($_.FullName); $doc.SaveAs([ref]($_.FullName -replace '\.docx$','.pdf'), [ref]17); $doc.Close() }}
$w.Quit()
$p = New-Object -ComObject PowerPoint.Application
Get-ChildItem $d -Filter *.pptx | ForEach-Object {{ $pr = $p.Presentations.Open($_.FullName, $true, $false, $false); $pr.SaveAs(($_.FullName -replace '\.pptx$','.pdf'), 32); $pr.Close() }}
$p.Quit()
"""

if sys.platform == "win32":
    r = subprocess.run(["powershell", "-NoProfile", "-Command", PDF_PS.format(docs=ROOT / "docs")],
                       capture_output=True, text=True)
    print("PDFs refreshed" if r.returncode == 0 else f"PDF export skipped: {r.stderr.strip()[:120]}")

DIST.mkdir(exist_ok=True)
out = DIST / "SecureVault_Submission.zip"
n = 0
with zipfile.ZipFile(out, "w", zipfile.ZIP_DEFLATED) as z:
    for f in sorted(ROOT.rglob("*")):
        rel = f.relative_to(ROOT)
        if f.is_dir() or EXCLUDE_DIRS & set(rel.parts) or f.name in EXCLUDE_FILES or f.name.startswith("~$"):
            continue
        z.write(f, Path("SecureVault") / rel)
        n += 1
    # a blank participants sheet so the kit is complete without anyone's real details
    z.writestr("SecureVault/phishing/participants.csv",
               "participant_id,name,email,consent_signed,consent_date,token,reported,reported_at\n"
               "P1,,,N,,,N,\nP2,,,N,,,N,\nP3,,,N,,,N,\n")
print(f"{n + 1} files -> {out} ({out.stat().st_size / 1e6:.1f} MB)")
