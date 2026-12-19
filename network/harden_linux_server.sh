#!/usr/bin/env bash
# SecureVault server baseline for a Linux (Ubuntu/Debian) lab server.
#   sudo bash network/harden_linux_server.sh          # apply
#   DRY=1 bash network/harden_linux_server.sh         # print only
set -euo pipefail
LAB_SUBNET="${LAB_SUBNET:-192.168.56.0/24}"
ADMIN_IP="${ADMIN_IP:-192.168.56.21}"
GW_IP="${GW_IP:-192.168.56.1}"
GW_MAC="${GW_MAC:-08:00:27:00:00:01}"
IFACE="${IFACE:-enp0s8}"
run() { echo "+ $*"; [ "${DRY:-0}" = "1" ] || eval "$@"; }

echo "== Firewall (ufw): default deny in, app only to lab subnet, SSH only from admin PC, rate-limited"
run "ufw --force reset"
run "ufw default deny incoming"
run "ufw default allow outgoing"
run "ufw allow from $LAB_SUBNET to any port 8443 proto tcp comment 'SecureVault HTTPS'"
run "ufw limit from $ADMIN_IP to any port 22 proto tcp comment 'SSH admin, rate limited'"
run "ufw deny 80/tcp comment 'no plaintext HTTP'"
run "ufw logging medium"
run "ufw --force enable"

echo "== Connection flood guard on the app port (max 30 new connections/min per source)"
run "iptables -I INPUT -p tcp --dport 8443 -m conntrack --ctstate NEW -m hashlimit --hashlimit-above 30/min --hashlimit-burst 40 --hashlimit-mode srcip --hashlimit-name sv8443 -j DROP"

echo "== Kernel network hardening"
cat <<'EOF' > /tmp/99-securevault.conf
net.ipv4.ip_forward = 0
net.ipv4.conf.all.rp_filter = 1
net.ipv4.conf.all.accept_redirects = 0
net.ipv4.conf.all.send_redirects = 0
net.ipv4.conf.all.accept_source_route = 0
net.ipv4.conf.all.arp_ignore = 1
net.ipv4.conf.all.arp_announce = 2
net.ipv4.tcp_syncookies = 1
net.ipv4.icmp_echo_ignore_broadcasts = 1
EOF
run "install -m 644 /tmp/99-securevault.conf /etc/sysctl.d/99-securevault.conf && sysctl --system >/dev/null"

echo "== Pin the gateway's MAC (ARP-spoofing prevention for the one binding that matters)"
run "ip neigh replace $GW_IP lladdr $GW_MAC nud permanent dev $IFACE"

echo "== SSH: keys only, no root"
run "sed -i 's/^#\\?PasswordAuthentication.*/PasswordAuthentication no/; s/^#\\?PermitRootLogin.*/PermitRootLogin no/' /etc/ssh/sshd_config && systemctl reload ssh"

echo "== Automatic security updates + fail2ban + arpwatch"
run "apt-get install -y unattended-upgrades fail2ban arpwatch >/dev/null && dpkg-reconfigure -f noninteractive unattended-upgrades"

echo "== Service account and key permissions"
run "id securevault >/dev/null 2>&1 || useradd --system --home /opt/securevault --shell /usr/sbin/nologin securevault"
run "chown -R securevault:securevault /opt/securevault/keys /opt/securevault/instance && chmod 700 /opt/securevault/keys /opt/securevault/instance"
echo "Done. Verify: ufw status verbose ; ss -tlnp ; ip neigh show $GW_IP"
