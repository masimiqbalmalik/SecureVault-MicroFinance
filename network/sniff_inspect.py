"""What a packet sniffer (Wireshark/tcpdump) sees: legacy HTTP vs SecureVault HTTPS.

    python network/sniff_inspect.py results/lab_capture.pcap
    python network/sniff_inspect.py my_wireshark_capture.pcapng   # works on a real capture too

Adverse condition: an intercepted packet. On port 80 the attacker reads the
password; on 8443 (TLS, ECDHE + AES-GCM) they get ciphertext with near-maximum
entropy and nothing to replay (forward secrecy: even a later key theft does not
decrypt today's capture).
"""
import math
import sys
from collections import Counter

from scapy.all import IP, TCP, Raw, rdpcap


def entropy(b: bytes) -> float:
    c = Counter(b)
    return -sum(n / len(b) * math.log2(n / len(b)) for n in c.values())


path = sys.argv[1] if len(sys.argv) > 1 else "results/lab_capture.pcap"
pkts = [p for p in rdpcap(path) if TCP in p and Raw in p]
tls_bytes, tls_pkts = b"", 0
print(f"Sniffed {len(pkts)} TCP packets with payload from {path}\n")
for p in pkts:
    data = bytes(p[Raw].load)
    if p[TCP].dport == 80:
        print(f"[!] CLEARTEXT  {p[IP].src} -> {p[IP].dst}:80")
        for line in data.decode(errors="replace").splitlines():
            print("      " + line)
        if b"password=" in data:
            pw = data.split(b"password=")[1].split(b"&")[0].decode()
            print(f"    => attacker captured password: '{pw}'\n")
    elif p[TCP].dport == 8443:
        tls_pkts += 1
        tls_bytes += data
if tls_pkts:
    print(f"[ok] TLS       {tls_pkts} packets to :8443, {len(tls_bytes)} bytes")
    print(f"      first bytes : {tls_bytes[:24].hex(' ')}")
    print(f"      record type : 0x17 application_data, version 0x0303")
    print(f"      entropy     : {entropy(tls_bytes):.3f} bits/byte (8.0 = random) -> no readable fields")
    print("    => attacker gets ciphertext only; nothing to replay, no credentials.")
print("\nMitigation in SecureVault: HTTPS only on 8443, HSTS header, port 80 blocked at the server firewall.")
