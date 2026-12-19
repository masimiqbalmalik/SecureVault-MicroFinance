# Live 3-machine lab: network and endpoint demonstration

Run this only on **your own lab machines**, on an isolated network (VirtualBox host-only network or a switch with no
other users). Never run arpspoof on the university or home network.

## Topology (VirtualBox host-only 192.168.56.0/24)
| Machine | IP | Role |
|---|---|---|
| SERVER | 192.168.56.10 | Windows 10/11 or Ubuntu; runs `run.py --host 0.0.0.0` |
| WS1 | 192.168.56.21 | Windows; loan officer / auditor browser; runs ArpGuard |
| WS2 (Kali) | 192.168.56.22 | red-team tests: arpspoof, Wireshark, phishing landing server |
| Gateway | 192.168.56.1 | the VirtualBox host adapter |

Write down the real MACs (`ipconfig /all`, `ip link`) and put them in `PROTECTED` at the top of `arp_guard.py`,
and in the static-ARP lines of `firewall_workstation.ps1` / `harden_linux_server.sh`.

## 1. Server
```powershell
python scripts\setup.py --reset --server-ip 192.168.56.10
.\network\firewall_server.ps1 -Apply -LabSubnet 192.168.56.0/24     # as Administrator
.\network\harden_windows.ps1 -Apply                                   # as Administrator
python run.py --host 0.0.0.0
```
(Linux server instead: `sudo bash network/harden_linux_server.sh`.)

## 2. WS1
Copy `keys\tls\ca.crt` from the server and double-click it: Install Certificate → Local Machine → Trusted Root
Certification Authorities. Add `192.168.56.10 securevault.lab` to `C:\Windows\System32\drivers\etc\hosts`.
```powershell
.\network\harden_audit.ps1                                  # screenshot BEFORE
.\network\firewall_workstation.ps1 -Apply -InterfaceAlias "Ethernet 2" -ServerMac <server-mac>
.\network\harden_windows.ps1 -Apply
.\network\harden_audit.ps1                                  # screenshot AFTER
Test-NetConnection 192.168.56.10 -Port 8443                 # True
Test-NetConnection 192.168.56.10 -Port 445                  # False (blocked)
```
Install Npcap (https://npcap.com) for live ArpGuard, then:
```powershell
python network\arp_guard.py --live --iface "Ethernet 2"
```

## 3. Attack from WS2 (Kali), against your own lab only
```bash
sudo sysctl -w net.ipv4.ip_forward=1
sudo arpspoof -i eth0 -t 192.168.56.21 192.168.56.10     # tell WS1 "I am the server"
# second terminal
sudo arpspoof -i eth0 -t 192.168.56.10 192.168.56.21
sudo wireshark &                                          # filter: tcp.port==8443 || arp
```
**Expected results, take a screenshot of each:**
1. ArpGuard on WS1 prints `CRITICAL R1-PROTECTED-IP-SPOOFED 192.168.56.10 ... Attacker's own IP: 192.168.56.22`.
2. With the static ARP entry applied, `arp -a` on WS1 still shows the real server MAC (prevention).
3. Wireshark shows only TLS Application Data on 8443, with no readable fields (TLS protects even a successful MITM).
4. Browsing `https://securevault.lab:8443` through a MITM proxy (e.g. `mitmproxy`) gives a certificate error that
   cannot be clicked through, because of HSTS.

Optional: `nmap --script sniffer-detect 192.168.56.0/24` from WS1 finds NICs in promiscuous mode (packet-sniffer
detection).

Stop the attack with Ctrl+C on both arpspoof terminals; arpspoof restores the original ARP entries.
