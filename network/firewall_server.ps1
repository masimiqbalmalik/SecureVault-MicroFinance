<#
SecureVault server firewall policy (Windows Defender Firewall).

    .\firewall_server.ps1                       # DRY RUN: prints what it would do
    .\firewall_server.ps1 -Apply                # apply (run as Administrator on the lab server)
    .\firewall_server.ps1 -Apply -LabSubnet 192.168.56.0/24

Policy: default-deny inbound. The only service exposed is HTTPS 8443, and only
to the lab subnet. Plaintext HTTP, SMB, RDP, WinRM and NetBIOS are explicitly
blocked (block rules beat allow rules in Windows Firewall). Dropped packets are
logged so IT ops can review blocked attempts.
#>
param(
    [switch]$Apply,
    [string]$LabSubnet = "192.168.56.0/24",
    [int]$AppPort = 8443
)

$rules = @(
    @{ DisplayName = "SV-Allow-HTTPS-App";  Direction = "Inbound"; Action = "Allow"; Protocol = "TCP"; LocalPort = "$AppPort"; RemoteAddress = $LabSubnet },
    @{ DisplayName = "SV-Allow-ICMP-Lab";   Direction = "Inbound"; Action = "Allow"; Protocol = "ICMPv4"; IcmpType = "8"; RemoteAddress = $LabSubnet },
    @{ DisplayName = "SV-Block-HTTP";       Direction = "Inbound"; Action = "Block"; Protocol = "TCP"; LocalPort = "80" },
    @{ DisplayName = "SV-Block-SMB";        Direction = "Inbound"; Action = "Block"; Protocol = "TCP"; LocalPort = "139,445" },
    @{ DisplayName = "SV-Block-NetBIOS";    Direction = "Inbound"; Action = "Block"; Protocol = "UDP"; LocalPort = "137,138" },
    @{ DisplayName = "SV-Block-RDP";        Direction = "Inbound"; Action = "Block"; Protocol = "TCP"; LocalPort = "3389" },
    @{ DisplayName = "SV-Block-WinRM";      Direction = "Inbound"; Action = "Block"; Protocol = "TCP"; LocalPort = "5985,5986" },
    @{ DisplayName = "SV-Block-App-Outside-Lab"; Direction = "Inbound"; Action = "Block"; Protocol = "TCP"; LocalPort = "$AppPort"; RemoteAddress = "Internet" }
)

Write-Host "SecureVault server firewall policy  (lab subnet $LabSubnet, app port $AppPort)" -ForegroundColor Cyan
Write-Host ("Mode: " + ($(if ($Apply) { "APPLY" } else { "DRY RUN (use -Apply as Administrator)" }))) -ForegroundColor Yellow
Write-Host ""
$profileCmd = "Set-NetFirewallProfile -Profile Domain,Private,Public -Enabled True -DefaultInboundAction Block -DefaultOutboundAction Allow -LogBlocked True -LogAllowed False -LogMaxSizeKilobytes 16384 -LogFileName '%systemroot%\system32\LogFiles\Firewall\securevault.log'"
Write-Host "  $profileCmd"
if ($Apply) { Invoke-Expression $profileCmd }

foreach ($r in $rules) {
    $args = ($r.GetEnumerator() | Sort-Object Name | ForEach-Object { "-$($_.Name) $($_.Value)" }) -join " "
    Write-Host ("  [{0,-5}] New-NetFirewallRule {1}" -f $r.Action.ToUpper(), $args)
    if ($Apply) {
        Get-NetFirewallRule -DisplayName $r.DisplayName -ErrorAction SilentlyContinue | Remove-NetFirewallRule
        New-NetFirewallRule @r -Profile Any -Group "SecureVault" | Out-Null
    }
}

if ($Apply) {
    Write-Host "`nApplied. Current SecureVault rules:" -ForegroundColor Green
    Get-NetFirewallRule -Group "SecureVault" | Select-Object DisplayName, Direction, Action, Enabled | Format-Table -AutoSize
    Write-Host "Test from a workstation:  Test-NetConnection <server-ip> -Port $AppPort   (True)"
    Write-Host "                          Test-NetConnection <server-ip> -Port 445         (False)"
}
