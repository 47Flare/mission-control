from pathlib import Path
import hashlib
import re
import unittest

import dev.core_release_promote as promoter

ROOT = Path(__file__).resolve().parents[1]
DEPLOY = ROOT / "deploy" / "standalone"


class StandaloneFirewallProfileTests(unittest.TestCase):
    def setUp(self):
        self.policy = (DEPLOY / "g63-core-standalone-firewall.nft").read_text(encoding="utf-8")
        self.reapply = (DEPLOY / "g63-core-standalone-firewall-reapply.nft").read_text(encoding="utf-8")
        self.unit = (DEPLOY / "47flare-core-standalone-firewall.service").read_text(encoding="utf-8")
        self.apply = (DEPLOY / "47flare-core-standalone-firewall-apply").read_text(encoding="utf-8")

    def test_loopback_allow_is_exact_and_precedes_mcp_drop(self):
        allow = ('iifname "lo" ip saddr 192.168.1.100 ip daddr 192.168.1.100 '
                 'tcp dport 18771 counter accept')
        self.assertEqual(self.policy.count(allow), 1)
        self.assertEqual(self.reapply.count(allow), 1)
        self.assertLess(self.policy.index(allow), self.policy.index("tcp dport 18771 counter drop"))
        self.assertLess(self.reapply.index(allow), self.reapply.index("tcp dport 18771 counter drop"))

    def test_sharedhost_rules_and_all_port_drops_are_preserved(self):
        for port in (18770, 18771, 8766):
            shared = (f'iifname "eth1" ip daddr 192.168.1.100 ip saddr 192.168.1.101 '
                      f'tcp dport {port} counter accept')
            deny = f"ip daddr 192.168.1.100 tcp dport {port} counter drop"
            self.assertIn(shared, self.policy)
            self.assertIn(deny, self.policy)
            self.assertIn(shared, self.reapply)
            self.assertIn(deny, self.reapply)
        self.assertIn("meta nfproto ipv6 tcp dport 22 counter drop", self.policy)
        self.assertIn("meta nfproto ipv6 tcp dport 22 counter drop", self.reapply)
        self.assertNotIn("flush ruleset", self.policy + self.reapply)

    def test_reapply_is_a_single_table_replacement_transaction(self):
        lines = [line.strip() for line in self.reapply.splitlines() if line.strip()]
        self.assertEqual(lines[0], "delete table inet g63_core_standalone")
        self.assertEqual(lines[1], "table inet g63_core_standalone {")
        self.assertNotIn("flush ruleset", self.reapply)
        self.assertNotIn("destroy table", self.reapply)

    def test_firewall_service_reapplies_without_delete_gap_or_stop_cleanup(self):
        self.assertIn("ExecStart=/usr/local/sbin/47flare-core-standalone-firewall-apply", self.unit)
        self.assertIn("ExecReload=/usr/local/sbin/47flare-core-standalone-firewall-apply", self.unit)
        self.assertNotIn("delete table", self.unit)
        self.assertNotIn("ExecStop=", self.unit)
        self.assertIn("Before=47flare-core-standalone.service", self.unit)

    def test_apply_helper_checks_then_uses_atomic_full_or_table_replacement(self):
        self.assertIn('if "$NFT" list table inet g63_core_standalone', self.apply)
        self.assertIn('"$NFT" -c -f "$REAPPLY"', self.apply)
        self.assertIn('exec "$NFT" -f "$REAPPLY"', self.apply)
        self.assertIn('"$NFT" -c -f "$BASE"', self.apply)
        self.assertIn('exec "$NFT" -f "$BASE"', self.apply)
        self.assertNotIn("flush ruleset", self.apply)
        self.assertIn("set -eu", self.apply)

    def test_mcp_unit_orders_after_firewall_and_has_timeout_margin(self):
        import re
        health = (ROOT / "plugins" / "mission_control_mcp" / "src" / "mission_control_mcp" /
                  "healthcheck.py").read_text(encoding="utf-8")
        attempts, retry_delay = re.search(r"probe\(settings, attempts=(\d+), delay=([\d.]+)\)", health).groups()
        request_timeout = re.search(r"urlopen\(request, timeout=([\d.]+)\)", health).group(1)
        attempts = int(attempts)
        retry_delay = float(retry_delay)
        request_timeout = float(request_timeout)
        max_probe_seconds = attempts * request_timeout + (attempts - 1) * retry_delay

        service = (ROOT / "deploy" / "mcp" / "47flare-mission-control-mcp.service").read_text(encoding="utf-8")
        unit = service.split("[Service]", 1)[0]
        timeout = float(re.search(r"^TimeoutStartSec=(\d+)s$", service, re.MULTILINE).group(1))
        self.assertIn("After=", unit)
        self.assertIn("47flare-core-standalone-firewall.service", unit)
        self.assertIn("Requires=47flare-core-standalone-firewall.service", unit)
        self.assertGreaterEqual(timeout, max_probe_seconds + 15.0)
        firewall = (DEPLOY / "47flare-core-standalone-firewall.service").read_text(encoding="utf-8")
        self.assertIn("Before=47flare-core-standalone.service", firewall)
        self.assertNotIn("ExecStop=", firewall)

    def test_host_promoter_pins_only_the_reviewed_five_files(self):
        wrapper = (ROOT / "dev" / "core-release.ps1").read_text(encoding="utf-8")
        expected = {
            "g63-core-standalone-firewall.nft": ROOT / "deploy" / "standalone" / "g63-core-standalone-firewall.nft",
            "g63-core-standalone-firewall-reapply.nft": ROOT / "deploy" / "standalone" / "g63-core-standalone-firewall-reapply.nft",
            "47flare-core-standalone-firewall-apply": ROOT / "deploy" / "standalone" / "47flare-core-standalone-firewall-apply",
            "47flare-core-standalone-firewall.service": ROOT / "deploy" / "standalone" / "47flare-core-standalone-firewall.service",
            "47flare-mission-control-mcp.service": ROOT / "deploy" / "mcp" / "47flare-mission-control-mcp.service",
        }
        self.assertEqual(set(promoter.FIREWALL_TARGETS), set(expected))
        self.assertEqual(len(expected), 5)
        for name, path in expected.items():
            actual = hashlib.sha256(path.read_bytes()).hexdigest()
            self.assertEqual(promoter.FIREWALL_TARGETS[name][1], actual)
            self.assertIn(actual, wrapper)


if __name__ == "__main__":
    unittest.main()
