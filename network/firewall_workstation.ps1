<#
SecureVault workstation firewall + ARP pinning (loan officer / auditor PCs).

    .\firewall_workstation.ps1                  # DRY RUN
    .\firewall_workstation.ps1 -Apply -InterfaceAlias "Ethernet 2" -ServerMac 08-00-27-aa-00-10

Inbound: block everything (workstations serve nothing).
Outbound: block SMB/NetBIOS to anything outside the lab subnet. This stops the
classic phishing trick where a link to file://attacker/share makes Windows send
the user's NTLM hash to the attacker.
ARP: a static (pinned) neighbour entry for the SecureVault server, so an ARP
reply from an attacker cannot redirect traffic to the server (ARP-spoofing
prevention). Trade-off: if the server's NIC changes, IT must update 2 PCs; we
accept that for 3 machines and do NOT pin every host (maintenance burden).
#>
param(
    [switch]$Apply,
    [string]$LabSubnet = "192.168.56.0/24",
    [string]$InterfaceAlias = "Ethernet",
    [string]$ServerIp = "192.168.56.10",
    [string]$ServerMac = "08-00-27-aa-00-10"
)

$cmds = @(
    "Set-NetFirewallProfile -Profile Domain,Private,Public -Enabled True -DefaultInboundAction Block -DefaultOutboundAction Allow -LogBlocked True",
    "New-NetFirewallRule -DisplayName 'SV-WS-Block-Outbound-SMB-NonLab' -Direction Outbound -Action Block -Protocol TCP -RemotePort 139,445 -RemoteAddress Internet -Group SecureVault",
    "New-NetFirewallRule -DisplayName 'SV-WS-Block-Inbound-RDP' -Direction Inbound -Action Block -Protocol TCP -LocalPort 3389 -Group SecureVault",
    "Remove-NetNeighbor -IPAddress $ServerIp -InterfaceAlias '$InterfaceAlias' -Confirm:`$false -ErrorAction SilentlyContinue",
    "New-NetNeighbor -IPAddress $ServerIp -LinkLayerAddress $ServerMac -InterfaceAlias '$InterfaceAlias' -State Permanent"
)
Write-Host "SecureVault workstation policy" -ForegroundColor Cyan
Write-Host ("Mode: " + ($(if ($Apply) { "APPLY" } else { "DRY RUN (use -Apply as Administrator)" }))) -ForegroundColor Yellow
foreach ($c in $cmds) {
    Write-Host "  $c"
    if ($Apply) { Invoke-Expression $c | Out-Null }
}
if ($Apply) { Get-NetNeighbor -IPAddress $ServerIp | Format-Table IPAddress, LinkLayerAddress, State }
