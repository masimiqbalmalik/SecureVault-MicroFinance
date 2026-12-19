<#
Apply the SecureVault Windows baseline (server and workstations).

    .\harden_windows.ps1            # DRY RUN: prints each change
    .\harden_windows.ps1 -Apply     # as Administrator, on the LAB machines only

Each line says which threat it addresses. Re-run harden_audit.ps1 afterwards.
#>
param([switch]$Apply)
$steps = @(
    @("Malware: SMB worms (WannaCry/EternalBlue)", "Set-SmbServerConfiguration -EnableSMB1Protocol `$false -Force"),
    @("Malware: real-time scanning",               "Set-MpPreference -DisableRealtimeMonitoring `$false"),
    @("Malware: block potentially unwanted apps",   "Set-MpPreference -PUAProtection Enabled"),
    @("Phishing: block Office child processes (ASR)", "Add-MpPreference -AttackSurfaceReductionRules_Ids D4F940AB-401B-4EFC-AADC-AD5F3C50688A -AttackSurfaceReductionRules_Actions Enabled"),
    @("Phishing: block exe from email/webmail (ASR)", "Add-MpPreference -AttackSurfaceReductionRules_Ids BE9BA2D9-53EA-4CDC-84E5-9B1EEEE46550 -AttackSurfaceReductionRules_Actions Enabled"),
    @("Credential theft: local lockout policy",     "net accounts /lockoutthreshold:5 /lockoutduration:15 /lockoutwindow:15 /minpwlen:12"),
    @("Credential theft: disable Guest",            "Disable-LocalUser -Name Guest"),
    @("Remote access: disable RDP",                 "Set-ItemProperty 'HKLM:\System\CurrentControlSet\Control\Terminal Server' -Name fDenyTSConnections -Value 1"),
    @("Unattended PC: lock after 10 minutes",       "Set-ItemProperty 'HKLM:\SOFTWARE\Microsoft\Windows\CurrentVersion\Policies\System' -Name InactivityTimeoutSecs -Value 600 -Type DWord"),
    @("Audit: log logon success/failure",           "auditpol /set /subcategory:`"Logon`" /success:enable /failure:enable"),
    @("Audit: log account lockouts",                "auditpol /set /subcategory:`"Account Lockout`" /failure:enable"),
    @("Data at rest: BitLocker on system drive",    "Enable-BitLocker -MountPoint `$env:SystemDrive -EncryptionMethod XtsAes256 -TpmProtector"),
    @("Network: firewall on, default deny inbound", "Set-NetFirewallProfile -Profile Domain,Private,Public -Enabled True -DefaultInboundAction Block")
)
Write-Host ("SecureVault Windows baseline - " + ($(if ($Apply) { "APPLYING" } else { "DRY RUN" }))) -ForegroundColor Cyan
foreach ($s in $steps) {
    Write-Host ("  {0,-46} {1}" -f $s[0], $s[1])
    if ($Apply) {
        try { Invoke-Expression $s[1] | Out-Null; Write-Host "      done" -ForegroundColor Green }
        catch { Write-Host "      skipped: $($_.Exception.Message)" -ForegroundColor Yellow }
    }
}
