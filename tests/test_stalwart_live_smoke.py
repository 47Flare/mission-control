import unittest

from dev.stalwart_live_smoke import validate_loopback_url


class StalwartLiveSmokeValidationTests(unittest.TestCase):
    def test_accepts_only_explicit_loopback_ip_origins(self):
        self.assertEqual(
            validate_loopback_url("http://127.0.0.1:8080/"),
            "http://127.0.0.1:8080",
        )
        self.assertEqual(
            validate_loopback_url("http://[::1]:58823"),
            "http://[::1]:58823",
        )

    def test_rejects_external_or_ambiguous_endpoints(self):
        for endpoint in (
            "https://127.0.0.1:8080",
            "http://localhost:8080",
            "http://127.0.0.2:8080",
            "http://192.168.1.200:8080",
            "http://127.0.0.1",
            "http://127.0.0.1:0",
            "http://user:secret@127.0.0.1:8080",
            "http://127.0.0.1:8080/admin",
            "http://127.0.0.1:8080/?target=internal",
            "http://127.0.0.1:8080/#fragment",
        ):
            with self.subTest(endpoint=endpoint), self.assertRaises(ValueError):
                validate_loopback_url(endpoint)


if __name__ == "__main__":
    unittest.main()
