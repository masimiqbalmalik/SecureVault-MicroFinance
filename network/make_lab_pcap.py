"""Build a reproducible capture of our own lab network, with a scripted attack in it.

    python network/make_lab_pcap.py      -> results/lab_capture.pcap

Use it to rehearse detection when the three lab machines are not available, and
to demo the exact same packets every time. The live version of the same attack
(Kali + arpspoof) is in network/LIVE_LAB.md. Nothing here touches a real network.

Timeline (lab addresses, see LIVE_LAB.md):
  t+0   normal ARP: officer PC (.21) asks for the server (.10), server answers
  t+2   gateway (.1) sends one gratuitous ARP          -> must NOT alert
  t+5   printer (.30) gets a new NIC (single MAC change) -> INFO only (false-alarm test)
  t+8   legacy HTTP (port 80) login in cleartext        -> visible to a sniffer
  t+10  SecureVault HTTPS (8443) traffic                 -> unreadable to a sniffer
  t+20  attacker (.22) starts arpspoof: claims .1 and .10 every 2 s for 30 s
"""
import os
from pathlib import Path

from scapy.all import ARP, IP, TCP, Ether, Raw, wrpcap

OUT = Path(__file__).resolve().parent.parent / "results" / "lab_capture.pcap"
GW, SRV, OFF, ATK, PRN = "192.168.56.1", "192.168.56.10", "192.168.56.21", "192.168.56.22", "192.168.56.30"
MAC = {GW: "08:00:27:00:00:01", SRV: "08:00:27:aa:00:10", OFF: "08:00:27:bb:00:21",
       ATK: "08:00:27:de:ad:22", PRN: "08:00:27:cc:00:30"}
BCAST = "ff:ff:ff:ff:ff:ff"
T0 = 1_766_131_200.0   # fixed start time so every run produces identical output
pkts = []


def at(t, p):
    p.time = T0 + t
    pkts.append(p)


def arp_req(t, src, dst):
    at(t, Ether(src=MAC[src], dst=BCAST) / ARP(op=1, hwsrc=MAC[src], psrc=src, pdst=dst))


def arp_rep(t, src, dst, mac=None, claim=None):
    at(t, Ether(src=mac or MAC[src], dst=MAC[dst]) /
       ARP(op=2, hwsrc=mac or MAC[src], psrc=claim or src, hwdst=MAC[dst], pdst=dst))


# normal traffic
arp_req(0.0, OFF, SRV); arp_rep(0.01, SRV, OFF)
arp_req(0.5, ATK, GW); arp_rep(0.51, GW, ATK)
arp_req(1.0, OFF, GW); arp_rep(1.01, GW, OFF)
at(2.0, Ether(src=MAC[GW], dst=BCAST) / ARP(op=2, hwsrc=MAC[GW], psrc=GW, hwdst=BCAST, pdst=GW))   # gratuitous
arp_req(3.0, PRN, GW); arp_rep(3.01, GW, PRN)
arp_req(4.0, OFF, PRN); arp_rep(4.01, PRN, OFF)
new_nic = "08:00:27:cc:99:30"
arp_req(5.0, OFF, PRN)
at(5.01, Ether(src=new_nic, dst=MAC[OFF]) / ARP(op=2, hwsrc=new_nic, psrc=PRN, hwdst=MAC[OFF], pdst=OFF))

# cleartext legacy HTTP vs TLS
body = b"username=officer.amna&password=Legacy-Portal-Pass1"
http = (b"POST /legacy/login HTTP/1.1\r\nHost: 192.168.56.10\r\nContent-Type: application/x-www-form-urlencoded\r\n"
        b"Content-Length: " + str(len(body)).encode() + b"\r\n\r\n" + body)
at(8.0, Ether(src=MAC[OFF], dst=MAC[SRV]) / IP(src=OFF, dst=SRV) / TCP(sport=51001, dport=80, flags="PA", seq=1000) / Raw(http))
for i in range(6):
    rec = b"\x17\x03\x03" + (512).to_bytes(2, "big") + os.urandom(512)       # TLS 1.2/1.3 application_data record
    at(10.0 + i * 0.2, Ether(src=MAC[OFF], dst=MAC[SRV]) / IP(src=OFF, dst=SRV) /
       TCP(sport=51002, dport=8443, flags="PA", seq=2000 + i * 517) / Raw(rec))

# the attack: arpspoof -t 192.168.56.21 192.168.56.1  and  -t .21 .10
for k in range(15):
    t = 20.0 + k * 2
    arp_rep(t, ATK, OFF, mac=MAC[ATK], claim=GW)
    arp_rep(t + 0.05, ATK, OFF, mac=MAC[ATK], claim=SRV)
    if k % 5 == 0:                                   # real owners keep answering, so the binding flaps
        arp_req(t + 0.5, OFF, GW); arp_rep(t + 0.51, GW, OFF)

OUT.parent.mkdir(exist_ok=True)
wrpcap(str(OUT), sorted(pkts, key=lambda p: p.time))
print(f"Wrote {len(pkts)} packets to {OUT}")
