import socket
import unittest
from unittest.mock import patch

from domain_watcher.security import PinnedHTTPTransport


class PinnedHTTPTransportTests(unittest.TestCase):
    def test_total_deadline_is_shared_across_addresses_and_phases(self):
        clock = [0.0]
        calls = []

        class Sock:
            def settimeout(self, _timeout): pass

        class SlowConnection:
            def __init__(self, hostname, address, port, timeout):
                self.hostname, self.address, self.port = hostname, address, port
                self.timeout, self.sock = timeout, Sock()
                calls.append(address)
            def connect(self):
                clock[0] += 1.5
            def request(self, *_args, **_kwargs):
                clock[0] += 0.6
            def close(self): pass

        transport = PinnedHTTPTransport()
        with patch("domain_watcher.security.monotonic", side_effect=lambda: clock[0]), \
             patch("domain_watcher.security._PinnedHTTPConnection", SlowConnection):
            with self.assertRaises(socket.timeout):
                transport.request("http://example.com/", ["93.184.216.34", "1.1.1.1"],
                                  timeout=2.0, max_bytes=1024)
        self.assertEqual(calls, ["93.184.216.34"])
        self.assertGreaterEqual(clock[0], 2.0)


if __name__ == "__main__":
    unittest.main()
