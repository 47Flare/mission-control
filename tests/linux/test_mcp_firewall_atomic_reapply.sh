#!/bin/sh
set -eu
trap 'status=$?; trap - EXIT; if [ "$status" -ne 0 ]; then printf "MCP_FIREWALL_TEST_FAILED status=%s\\n" "$status" >&2; fi; exit "$status"' EXIT

ROOT=/src
DEPLOY="$ROOT/deploy/standalone"
install -d -m 0755 /etc/47flare-core-standalone /etc/systemd/system
install -m 0644 "$DEPLOY/g63-core-standalone-firewall.nft" /etc/47flare-core-standalone/firewall.nft
install -m 0644 "$DEPLOY/g63-core-standalone-firewall-reapply.nft" /etc/47flare-core-standalone/firewall-reapply.nft
install -m 0755 "$DEPLOY/47flare-core-standalone-firewall-apply" /usr/local/sbin/47flare-core-standalone-firewall-apply

echo MCP_FIREWALL_STAGE=sentinel-create
nft add table inet sentinel
echo MCP_FIREWALL_STAGE=base-check
nft -c -f /etc/47flare-core-standalone/firewall.nft
echo MCP_FIREWALL_STAGE=initial-apply
/usr/local/sbin/47flare-core-standalone-firewall-apply
echo MCP_FIREWALL_STAGE=reapply-check
nft -c -f /etc/47flare-core-standalone/firewall-reapply.nft
echo MCP_FIREWALL_STAGE=reapply-twice
/usr/local/sbin/47flare-core-standalone-firewall-apply
/usr/local/sbin/47flare-core-standalone-firewall-apply
echo MCP_FIREWALL_STAGE=sentinel-preserved
nft list table inet sentinel >/dev/null

echo MCP_FIREWALL_STAGE=rule-inventory
chain=$(nft list chain inet g63_core_standalone lan_guard)
printf '%s\n' "$chain" | grep -E 'iifname "lo" ip saddr 192\.168\.1\.100 ip daddr 192\.168\.1\.100 tcp dport 18771 counter( packets [0-9]+ bytes [0-9]+)? accept' >/dev/null
for port in 18770 18771 8766; do
    printf '%s\n' "$chain" | grep -E "iifname \"eth1\" ip daddr 192\\.168\\.1\\.100 ip saddr 192\\.168\\.1\\.101 tcp dport $port counter( packets [0-9]+ bytes [0-9]+)? accept" >/dev/null
    printf '%s\n' "$chain" | grep -E "ip daddr 192\\.168\\.1\\.100 tcp dport $port counter( packets [0-9]+ bytes [0-9]+)? drop" >/dev/null
done
count=$(printf '%s\n' "$chain" | grep -Ec 'iifname "lo" ip saddr 192\.168\.1\.100 ip daddr 192\.168\.1\.100 tcp dport 18771 counter( packets [0-9]+ bytes [0-9]+)? accept')
test "$count" -eq 1

echo MCP_FIREWALL_STAGE=systemd-unit-verify
install -m 0644 "$DEPLOY/47flare-core-standalone-firewall.service" /etc/systemd/system/47flare-core-standalone-firewall.service
systemd-analyze verify /etc/systemd/system/47flare-core-standalone-firewall.service
echo MCP_FIREWALL_LINUX_OK nftables="$(nft --version)"
