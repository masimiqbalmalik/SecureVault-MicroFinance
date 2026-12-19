# Minimal Linux node for the SecureVault live ARP lab (server / victim / attacker).
# Built once, run as three containers on an isolated bridge. See run_live_lab.sh.
FROM python:3.12-slim-bookworm
RUN apt-get update && apt-get install -y --no-install-recommends \
        dsniff iproute2 net-tools iputils-ping tcpdump procps \
    && rm -rf /var/lib/apt/lists/*
RUN pip install --no-cache-dir scapy
COPY arp_guard.py /app/network/arp_guard.py
WORKDIR /app
