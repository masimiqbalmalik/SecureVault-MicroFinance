<#
Read-only hardening audit for SecureVault Windows machines (server + workstations).
Changes nothing. Run it before and after hardening to show the difference.

    powershell -ExecutionPolicy Bypass -File network\harden_audit.ps1
    (run as Administrator to also see the SMBv1 and BitLocker checks)
#>
$results = New-Object System.Collections.Generic.List[object]
function Add-Check($area, $check, $status, $detail) {
    $results.Add([pscustomobject]@{ Area = $area; Check = $check; Status = $status; Detail = $detail })
}

# Firewall
foreach ($p in Get-NetFirewallProfile) {
    $ok = $p.Enabled -and $p.DefaultInboundAction -ne "Allow"
    Add-Check "Firewall" "$($p.Name) profile on, inbound default block" ($(if ($ok) { "PASS" } else { "FAIL" })) "Enabled=$($p.Enabled) Inbound=$($p.DefaultInboundAction)"
}
# Defender
try {
    $d = Get-MpComputerStatus -ErrorAction Stop
    Add-Check "Malware" "Defender real-time protection" ($(if ($d.RealTimeProtectionEnabled) { "PASS" } else { "FAIL" })) "RealTime=$($d.RealTimeProtectionEnabled)"
    $age = ((Get-Date) - $d.AntivirusSignatureLastUpdated).Days
    Add-Check "Malware" "Signatures updated in last 3 days" ($(if ($age -le 3) { "PASS" } else { "WARN" })) "$age day(s) old"
} catch { Add-Check "Malware" "Defender status" "INFO" "not readable: $($_.Exception.Message.Split('.')[0])" }
# SMBv1
try {
    $smb = Get-SmbServerConfiguration -ErrorAction Stop
    Add-Check "Network" "SMBv1 disabled" ($(if (-not $smb.EnableSMB1Protocol) { "PASS" } else { "FAIL" })) "SMB1=$($smb.EnableSMB1Protocol)"
} catch { Add-Check "Network" "SMBv1 disabled" "INFO" "needs Administrator" }
# RDP
$rdp = (Get-ItemProperty "HKLM:\System\CurrentControlSet\Control\Terminal Server" -ErrorAction SilentlyContinue).fDenyTSConnections
Add-Check "Network" "Remote Desktop disabled" ($(if ($rdp -eq 1) { "PASS" } else { "WARN" })) "fDenyTSConnections=$rdp"
# UAC
$lua = (Get-ItemProperty "HKLM:\SOFTWARE\Microsoft\Windows\CurrentVersion\Policies\System" -ErrorAction SilentlyContinue).EnableLUA
Add-Check "Endpoint" "UAC enabled" ($(if ($lua -eq 1) { "PASS" } else { "FAIL" })) "EnableLUA=$lua"
# Guest
try {
    $g = Get-LocalUser -Name Guest -ErrorAction Stop
    Add-Check "Accounts" "Guest account disabled" ($(if (-not $g.Enabled) { "PASS" } else { "FAIL" })) "Enabled=$($g.Enabled)"
} catch { Add-Check "Accounts" "Guest account" "INFO" "not present" }
# Password / lockout policy
$na = net accounts 2>$null
$minLen = ($na | Select-String "Minimum password length").ToString().Split(":")[-1].Trim()
$lock = ($na | Select-String "Lockout threshold").ToString().Split(":")[-1].Trim()
Add-Check "Accounts" "Local min password length >= 12" ($(if ([int]$minLen -ge 12) { "PASS" } else { "WARN" })) "min=$minLen"
Add-Check "Accounts" "Local lockout threshold set" ($(if ($lock -ne "Never") { "PASS" } else { "WARN" })) "threshold=$lock"
# Screen lock
$inact = (Get-ItemProperty "HKLM:\SOFTWARE\Microsoft\Windows\CurrentVersion\Policies\System" -ErrorAction SilentlyContinue).InactivityTimeoutSecs
Add-Check "Endpoint" "Auto screen lock <= 900 s" ($(if ($inact -and $inact -le 900) { "PASS" } else { "WARN" })) "InactivityTimeoutSecs=$inact"
# BitLocker
try {
    $bl = Get-BitLockerVolume -MountPoint $env:SystemDrive -ErrorAction Stop
    Add-Check "Data" "BitLocker on system drive" ($(if ($bl.ProtectionStatus -eq "On") { "PASS" } else { "WARN" })) "Protection=$($bl.ProtectionStatus)"
} catch { Add-Check "Data" "BitLocker on system drive" "INFO" "needs Administrator" }
# Updates
$hf = Get-HotFix -ErrorAction SilentlyContinue | Where-Object InstalledOn | Sort-Object InstalledOn -Descending | Select-Object -First 1
if ($hf) {
    $days = ((Get-Date) - $hf.InstalledOn).Days
    Add-Check "Patching" "Update installed in last 45 days" ($(if ($days -le 45) { "PASS" } else { "WARN" })) "$($hf.HotFixID) $days day(s) ago"
}
# Listening services
$listen = Get-NetTCPConnection -State Listen -ErrorAction SilentlyContinue | Where-Object { $_.LocalAddress -notin @("127.0.0.1", "::1") } |
    Select-Object -ExpandProperty LocalPort -Unique | Sort-Object
$risky = $listen | Where-Object { $_ -in 21, 23, 80, 445, 3389, 5985 }
Add-Check "Network" "No risky ports listening on LAN (21,23,80,445,3389,5985)" ($(if (-not $risky) { "PASS" } else { "WARN" })) ("listening: " + (($listen | Select-Object -First 12) -join ","))

$results | Format-Table -AutoSize -Wrap
$p = ($results | Where-Object Status -eq "PASS").Count
$f = ($results | Where-Object Status -eq "FAIL").Count
$w = ($results | Where-Object Status -eq "WARN").Count
Write-Host "PASS=$p  WARN=$w  FAIL=$f   (fix with network\harden_windows.ps1 -Apply)"
