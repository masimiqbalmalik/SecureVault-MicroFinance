#!/usr/bin/env bash
# Apply and VERIFY the network-layer server hardening on an isolated privileged Linux node.
# (The full baseline in harden_linux_server.sh also does ufw/systemd/fail2ban, which need a
#  real VM; those are shown in DRY mode. The kernel + ARP hardening below is applied for real.)
set -e
export MSYS_NO_PATHCONV=1
cd "$(dirname "$0")/../.."
IMG=svlab-node
OUT=results/live_arp
mkdir -p "$OUT"
docker rm -f sv-harden >/dev/null 2>&1 || true
docker run -d --name sv-harden --privileged $IMG sleep infinity >/dev/null

KEYS="rp_filter accept_redirects send_redirects accept_source_route arp_ignore arp_announce"
read -r -d '' SHOW <<'EOF' || true
for k in rp_filter accept_redirects send_redirects accept_source_route arp_ignore arp_announce; do
  printf '  net.ipv4.conf.all.%-20s = %s\n' "$k" "$(cat /proc/sys/net/ipv4/conf/all/$k)"
done
printf '  net.ipv4.tcp_syncookies%14s = %s\n' '' "$(cat /proc/sys/net/ipv4/tcp_syncookies)"
EOF

{
echo "=== BEFORE hardening (Linux defaults) ==="
docker exec sv-harden bash -c "$SHOW"

echo
echo "=== apply net.ipv4 hardening from harden_linux_server.sh ==="
docker exec sv-harden bash -c '
sysctl -w net.ipv4.conf.all.rp_filter=1 \
         net.ipv4.conf.all.accept_redirects=0 \
         net.ipv4.conf.all.send_redirects=0 \
         net.ipv4.conf.all.accept_source_route=0 \
         net.ipv4.conf.all.arp_ignore=1 \
         net.ipv4.conf.all.arp_announce=2 \
         net.ipv4.tcp_syncookies=1 \
         net.ipv4.icmp_echo_ignore_broadcasts=1'

echo
echo "=== AFTER hardening ==="
docker exec sv-harden bash -c "$SHOW"

echo
echo "=== pin the gateway MAC (ARP-spoof prevention), then show the permanent entry ==="
docker exec sv-harden ip neigh replace 192.168.56.1 lladdr 08:00:27:00:00:01 nud permanent dev eth0
docker exec sv-harden ip neigh show 192.168.56.1

echo
echo "=== full baseline preview (ufw/systemd/fail2ban parts; applied on a real VM) ==="
DRY=1 LAB_SUBNET=192.168.56.0/24 bash network/harden_linux_server.sh 2>/dev/null | grep "^+ " | head -10
} | tee "$OUT/hardening_applied.txt"

docker rm -f sv-harden >/dev/null
echo "DONE."
