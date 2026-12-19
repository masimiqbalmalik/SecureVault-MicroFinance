<#
The whole phishing exercise in two commands.

  START (after every participant has signed the consent form and participants.csv has consent_signed = Y):
      .\phishing\run_exercise.ps1 -Start -BaseUrl http://<this-PC-IP>:8081
  FINISH (after the 7-day window; mark reported = Y in participants.csv for anyone who reported it):
      .\phishing\run_exercise.ps1 -Finish
#>
param([switch]$Start, [switch]$Finish, [string]$BaseUrl = "http://192.168.56.10:8081")
$root = Split-Path $PSScriptRoot -Parent
$py = Join-Path $root ".venv\Scripts\python.exe"
Set-Location $root

if ($Start) {
    $BaseUrl | Set-Content -Encoding ascii results\phish_base_url.txt
    & $py phishing\generate_links.py --base $BaseUrl
    & $py phishing\make_emails.py
    Write-Host "`nOpen each results\outbox\P*.eml and press Send (or paste the .html into Gmail)." -ForegroundColor Cyan
    Write-Host "Landing server starting on port 8081. Keep this window open for the whole window (Ctrl+C to stop)." -ForegroundColor Cyan
    & $py phishing\phish_server.py --host 0.0.0.0 --port 8081
}
elseif ($Finish) {
    & $py phishing\report_results.py
    & $py docs\build_docs.py
    & $py scripts\package_submission.py
    Write-Host "`nNow write section 5 ('What the exercise reveals') in docs\SecureVault_Phishing_Exercise_Report.docx, then rerun -Finish." -ForegroundColor Yellow
}
else { Get-Help $MyInvocation.MyCommand.Path }
