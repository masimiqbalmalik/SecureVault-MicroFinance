#!/usr/bin/env bash
# Live ARP-spoofing detection on an ISOLATED Docker bridge (no real network touched).
#
#   SERVER  192.168.56.10  mac 08:00:27:aa:00:10   (the protected SecureVault server)
#   WS1     192.168.56.21                           (victim; runs arp_guard --live)
#   WS2     192.168.56.22  mac 08:00:27:bb:00:22    (attacker; runs arpspoof)
#
# arp_guard's PROTECTED table already pins 192.168.56.10 -> 08:00:27:aa:00:10, so no edits.
set -e
export MSYS_NO_PATHCONV=1                   # stop Git Bash rewriting /tmp and container:/path args
cd "$(dirname "$0")/../.."                 # repo root
NET=svlab
IMG=svlab-node
OUT=results/live_arp
mkdir -p "$OUT"

echo "=== cleanup any previous run ==="
docker rm -f sv-server sv-ws1 sv-ws2 >/dev/null 2>&1 || true
docker network rm $NET >/dev/null 2>&1 || true

echo "=== build node image ==="
docker build -q -t $IMG -f network/docker/Dockerfile network

echo "=== create isolated lab network 192.168.56.0/24 ==="
docker network create --driver bridge --subnet 192.168.56.0/24 --gateway 192.168.56.1 $NET >/dev/null

run() { docker run -d --name "$1" --network $NET --ip "$2" "${@:3}" $IMG sleep infinity >/dev/null; }
run sv-server 192.168.56.10 --mac-address 08:00:27:aa:00:10
run sv-ws1    192.168.56.21 --cap-add NET_ADMIN --cap-add NET_RAW
run sv-ws2    192.168.56.22 --mac-address 08:00:27:bb:00:22 --cap-add NET_ADMIN --cap-add NET_RAW
sleep 2

echo "=== warm up normal ARP (victim learns the real server MAC) ==="
docker exec sv-ws1 ping -c1 -W1 192.168.56.10 >/dev/null
docker exec sv-ws1 ping -c1 -W1 192.168.56.22 >/dev/null

echo "=== WS1 ARP cache BEFORE attack ===" | tee "$OUT/cache_before.txt"
docker exec sv-ws1 arp -n | tee -a "$OUT/cache_before.txt"

echo "=== start live detector on WS1 ==="
docker exec -d sv-ws1 sh -c 'python -u network/arp_guard.py --live --iface eth0 --no-color > /tmp/arp.out 2>&1'
sleep 2

echo "=== WS2 launches arpspoof: tells WS1 that 192.168.56.10 is at the attacker MAC ==="
docker exec -d sv-ws2 sh -c 'arpspoof -i eth0 -t 192.168.56.21 192.168.56.10 > /tmp/spoof.out 2>&1'
sleep 9

echo "=== WS1 ARP cache DURING attack (poisoned) ===" | tee "$OUT/cache_poisoned.txt"
docker exec sv-ws1 arp -n | tee -a "$OUT/cache_poisoned.txt"

echo "=== apply prevention: static ARP entry for the server on WS1 ==="
docker exec sv-ws1 arp -s 192.168.56.10 08:00:27:aa:00:10
sleep 6

echo "=== WS1 ARP cache AFTER static pin (attack ongoing, but entry holds) ===" | tee "$OUT/cache_protected.txt"
docker exec sv-ws1 arp -n | tee -a "$OUT/cache_protected.txt"

echo "=== stop attack ==="
docker exec sv-ws2 pkill arpspoof || true
sleep 1

echo "=== live detector output (WS1) ==="
docker exec sv-ws1 pkill -INT -f arp_guard.py || true
sleep 2
docker cp sv-ws1:/tmp/arp.out "$OUT/arp_guard_live.txt"
docker cp sv-ws1:/app/results/arp_alerts.jsonl "$OUT/arp_alerts.jsonl" 2>/dev/null || true
cat "$OUT/arp_guard_live.txt"

echo "=== teardown ==="
docker rm -f sv-server sv-ws1 sv-ws2 >/dev/null
docker network rm $NET >/dev/null
echo "DONE. Evidence in $OUT/"
