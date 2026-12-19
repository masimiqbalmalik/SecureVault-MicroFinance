"""ARP-spoofing / ARP cache-poisoning detector for the SecureVault lab network.

Modes
    python network/arp_guard.py --pcap results/lab_capture.pcap      # offline, any OS
    python network/arp_guard.py --live --iface eth0                  # live (Linux root, or Windows + Npcap)
    python network/arp_guard.py --arp-table --interval 10            # poll the OS ARP cache (no driver needed)

Detection rules and thresholds (Detection vs false alarms)
    R1  CRITICAL  A protected IP (gateway, SecureVault server) is claimed by a MAC that is
                  not its known MAC. Fires on the FIRST packet: these two addresses never
                  legitimately change in our 3-machine lab, so there is no false-alarm cost.
    R2  ALERT     Any other IP changes MAC >= FLAP_THRESHOLD times within FLAP_WINDOW s.
                  A single change is only INFO, because DHCP re-leases and a new laptop
                  produce one change; a poisoner must keep re-sending, which flaps.
    R3  ALERT     One MAC sends >= UNSOLICITED_THRESHOLD ARP replies nobody asked for within
                  UNSOLICITED_WINDOW s. One gratuitous ARP at boot is normal; a stream is not.
    R4  INFO      Attribution: the attacking MAC's own IP, if it ever announced one.
Alerts are de-duplicated per (rule, ip, mac) for 60 s so the console is not flooded.
"""
from __future__ import annotations

import argparse
import json
import re
import subprocess
import sys
import time
from collections import defaultdict, deque
from pathlib import Path

# Known-good bindings for the lab (edit to match your machines: `ipconfig /all` / `ip link`).
PROTECTED = {
    "192.168.56.1": "08:00:27:00:00:01",    # gateway / host-only router
    "192.168.56.10": "08:00:27:aa:00:10",   # SecureVault server
}
FLAP_WINDOW = 60
FLAP_THRESHOLD = 2
UNSOLICITED_WINDOW = 10
UNSOLICITED_THRESHOLD = 5
REQUEST_MEMORY = 3.0          # a reply within 3 s of a matching request is "solicited"

COLORS = {"CRITICAL": "\033[97;41m", "ALERT": "\033[91m", "WARN": "\033[93m", "INFO": "\033[96m", "END": "\033[0m"}
LOG = Path(__file__).resolve().parent.parent / "results" / "arp_alerts.jsonl"


class ArpGuard:
    def __init__(self, protected=None, color=True):
        self.protected = {k: v.lower() for k, v in (protected or PROTECTED).items()}
        self.table: dict[str, str] = {}
        self.ip_of_mac: dict[str, str] = {}
        self.changes = defaultdict(deque)
        self.requests: dict[str, float] = {}
        self.unsolicited = defaultdict(deque)
        self.last_alert: dict[tuple, float] = {}
        self.counts = defaultdict(int)
        self.color = color
        LOG.parent.mkdir(exist_ok=True)

    def _emit(self, t, sev, rule, ip, mac, msg):
        key = (rule, ip, mac)
        if t - self.last_alert.get(key, -1e9) < 60:
            return
        self.last_alert[key] = t
        self.counts[sev] += 1
        stamp = time.strftime("%H:%M:%S", time.localtime(t))
        c, e = (COLORS[sev], COLORS["END"]) if self.color else ("", "")
        print(f"{stamp} {c}[{sev:<8}]{e} {rule} {msg}")
        with LOG.open("a") as f:
            f.write(json.dumps({"ts": t, "severity": sev, "rule": rule, "ip": ip, "mac": mac, "msg": msg}) + "\n")

    def process(self, t: float, op: int, src_mac: str, src_ip: str, dst_ip: str) -> None:
        """op 1 = who-has (request), op 2 = is-at (reply)."""
        src_mac = src_mac.lower()
        if src_ip == "0.0.0.0":
            return                                           # ARP probe (address conflict detection)
        if op == 1:
            self.requests[dst_ip] = t
        # R3: unsolicited replies
        if op == 2 and t - self.requests.get(src_ip, -1e9) > REQUEST_MEMORY:
            q = self.unsolicited[src_mac]
            q.append(t)
            while q and t - q[0] > UNSOLICITED_WINDOW:
                q.popleft()
            if len(q) >= UNSOLICITED_THRESHOLD:
                self._emit(t, "ALERT", "R3-UNSOLICITED-FLOOD", src_ip, src_mac,
                           f"{src_mac} sent {len(q)} unsolicited ARP replies in {UNSOLICITED_WINDOW}s (poisoning pattern)")
        # R1: protected bindings
        expected = self.protected.get(src_ip)
        if expected and src_mac != expected:
            owner = self.ip_of_mac.get(src_mac, "unknown")
            self._emit(t, "CRITICAL", "R1-PROTECTED-IP-SPOOFED", src_ip, src_mac,
                       f"{src_ip} (protected) claimed by {src_mac}; real MAC is {expected}. Attacker's own IP: {owner}")
            return
        # R2: binding changes
        old = self.table.get(src_ip)
        if old and old != src_mac:
            q = self.changes[src_ip]
            q.append(t)
            while q and t - q[0] > FLAP_WINDOW:
                q.popleft()
            if len(q) >= FLAP_THRESHOLD:
                self._emit(t, "ALERT", "R2-MAC-FLAPPING", src_ip, src_mac,
                           f"{src_ip} switched MAC {len(q)} times in {FLAP_WINDOW}s ({old} -> {src_mac})")
            else:
                self._emit(t, "INFO", "R2-MAC-CHANGED", src_ip, src_mac,
                           f"{src_ip} moved {old} -> {src_mac} (single change: DHCP/NIC swap is normal, watching)")
        self.table[src_ip] = src_mac
        if src_ip not in self.protected:
            self.ip_of_mac.setdefault(src_mac, src_ip)

    def summary(self):
        print("\nSummary: " + ", ".join(f"{k}={v}" for k, v in sorted(self.counts.items())) if self.counts
              else "\nSummary: no alerts")


def run_pcap(path, guard):
    from scapy.all import ARP, rdpcap
    pkts = rdpcap(str(path))
    n = 0
    for p in pkts:
        if ARP in p:
            n += 1
            a = p[ARP]
            guard.process(float(p.time), int(a.op), a.hwsrc, a.psrc, a.pdst)
    print(f"\nAnalysed {len(pkts)} packets ({n} ARP) from {path}")


def run_live(iface, guard):
    from scapy.all import ARP, sniff
    print(f"Listening for ARP on {iface or 'default interface'}... Ctrl+C to stop")
    sniff(filter="arp", iface=iface, store=False,
          prn=lambda p: guard.process(time.time(), int(p[ARP].op), p[ARP].hwsrc, p[ARP].psrc, p[ARP].pdst))


def read_arp_table():
    out = subprocess.run(["arp", "-a"], capture_output=True, text=True).stdout
    pairs = re.findall(r"(\d+\.\d+\.\d+\.\d+)\s+([0-9a-fA-F]{2}(?:[-:][0-9a-fA-F]{2}){5})", out)
    return [(ip, mac.replace("-", ":").lower()) for ip, mac in pairs]


def run_arp_table(interval, guard, once=False):
    """No capture driver needed. Flags: protected IP with wrong MAC, and one unicast MAC
    answering for several IPs (the classic symptom of a poisoned cache)."""
    while True:
        entries = [(ip, m) for ip, m in read_arp_table()
                   if not m.startswith(("ff:ff", "01:00:5e", "33:33")) and not ip.endswith(".255")]
        by_mac = defaultdict(list)
        for ip, mac in entries:
            by_mac[mac].append(ip)
            guard.process(time.time(), 2, mac, ip, ip)
        for mac, ips in by_mac.items():
            if len(ips) > 1:
                guard._emit(time.time(), "ALERT", "T1-DUPLICATE-MAC", ",".join(ips), mac,
                            f"one MAC {mac} answers for {len(ips)} IPs: {', '.join(ips)}")
        print(f"[{time.strftime('%H:%M:%S')}] checked {len(entries)} ARP cache entries")
        if once:
            return
        time.sleep(interval)


if __name__ == "__main__":
    ap = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    g = ap.add_mutually_exclusive_group(required=True)
    g.add_argument("--pcap")
    g.add_argument("--live", action="store_true")
    g.add_argument("--arp-table", action="store_true")
    ap.add_argument("--iface")
    ap.add_argument("--interval", type=int, default=10)
    ap.add_argument("--once", action="store_true")
    ap.add_argument("--no-color", action="store_true")
    a = ap.parse_args()
    guard = ArpGuard(color=not a.no_color)
    print(f"ArpGuard  protected={guard.protected}\n  thresholds: flap>={FLAP_THRESHOLD}/{FLAP_WINDOW}s, "
          f"unsolicited>={UNSOLICITED_THRESHOLD}/{UNSOLICITED_WINDOW}s\n")
    try:
        if a.pcap:
            run_pcap(a.pcap, guard)
        elif a.live:
            run_live(a.iface, guard)
        else:
            run_arp_table(a.interval, guard, once=a.once)
    except KeyboardInterrupt:
        pass
    guard.summary()
    sys.exit(1 if guard.counts.get("CRITICAL") or guard.counts.get("ALERT") else 0)
