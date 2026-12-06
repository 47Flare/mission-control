#!/bin/sh
set -eu

ROOT=/src
DEPLOY="$ROOT/deploy/standalone"
install -d -m 0755 /etc/47flare-core-standalone /etc/systemd/system
install -m 0644 "$DEPLOY/g63-core-standalone-firewall.nft" /etc/47flare-core-standalone/firewall.nft
install -m 0644 "$DEPLOY/g63-core-standalone-firewall-reapply.nft" /etc/47flare-core-standalone/firewall-reapply.nft
install -m 0755 "$DEPLOY/47flare-core-standalone-firewall-apply" /usr/local/sbin/47flare-core-standalone-firewall-apply

nft add table inet sentinel
nft -c -f /etc/47flare-core-standalone/firewall.nft
/usr/local/sbin/47flare-core-standalone-firewall-apply
nft -c -f /etc/47flare-core-standalone/firewall-reapply.nft
/usr/local/sbin/47flare-core-standalone-firewall-apply
/usr/local/sbin/47flare-core-standalone-firewall-apply
nft list table inet sentinel >/dev/null

chain=$(nft list chain inet g63_core_standalone lan_guard)
printf '%s\n' "$chain" | grep -F 'iifname "lo" ip saddr 192.168.1.100 ip daddr 192.168.1.100 tcp dport 18771 counter accept' >/dev/null
for port in 18770 18771 8766; do
    printf '%s\n' "$chain" | grep -F "iifname \"eth1\" ip daddr 192.168.1.100 ip saddr 192.168.1.101 tcp dport $port counter accept" >/dev/null
    printf '%s\n' "$chain" | grep -F "ip daddr 192.168.1.100 tcp dport $port counter drop" >/dev/null
done
count=$(printf '%s\n' "$chain" | grep -Fc 'iifname "lo" ip saddr 192.168.1.100 ip daddr 192.168.1.100 tcp dport 18771 counter accept')
test "$count" -eq 1

install -m 0644 "$DEPLOY/47flare-core-standalone-firewall.service" /etc/systemd/system/47flare-core-standalone-firewall.service
systemd-analyze verify /etc/systemd/system/47flare-core-standalone-firewall.service
echo MCP_FIREWALL_LINUX_OK nftables="$(nft --version)"
