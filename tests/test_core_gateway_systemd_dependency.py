from pathlib import Path
import unittest


ROOT = Path(__file__).parents[1]


class CoreGatewaySystemdDependencyTests(unittest.TestCase):
    def test_core_start_wants_the_single_gateway_host_unit(self):
        dropin = (ROOT / "deploy" / "standalone" /
                  "47flare-core-application-gateway-host.conf").read_text(encoding="utf-8")
        self.assertIn("[Unit]", dropin)
        self.assertIn("Wants=47flare-application-gateway-host.service", dropin)
        self.assertNotIn("ExecStart=", dropin)
        self.assertNotIn("Conflicts=", dropin)

    def test_gateway_host_still_tracks_core_stop_and_start_order(self):
        unit = (ROOT / "deploy" / "standalone" /
                "47flare-application-gateway-host.service").read_text(encoding="utf-8")
        self.assertIn("After=network-online.target 47flare-core-standalone.service", unit)
        self.assertIn("PartOf=47flare-core-standalone.service", unit)


if __name__ == "__main__":
    unittest.main()
