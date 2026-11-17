import unittest
from types import SimpleNamespace

from core.dns_resolver import DNSResolution, DNSResolver, DNSResolverError


class _Record:
    def __init__(self, value):
        self.value = value

    def to_text(self):
        return self.value


class _RRset(list):
    ttl = 120


class _Backend:
    def __init__(self, values=(), *, canonical="mail.example.com.", fail=None):
        self.values = values
        self.canonical = canonical
        self.fail = fail
        self.calls = []

    def resolve(self, name, record_type, **kwargs):
        self.calls.append((name, record_type, kwargs))
        if self.fail:
            raise self.fail
        rrset = _RRset(_Record(value) for value in self.values)
        return SimpleNamespace(
            rrset=rrset if self.values else None,
            canonical_name=self.canonical,
        )


class CoreDNSResolverTests(unittest.TestCase):
    def test_resolve_compatibility_and_structured_result(self):
        backend = _Backend(["10 mx.example.com."])
        resolver = DNSResolver(backend=backend)

        self.assertEqual(resolver.resolve("Example.COM", "mx"), ["10 mx.example.com."])
        result = resolver.query("example.com.", "MX")
        self.assertIsInstance(result, DNSResolution)
        self.assertEqual(result.query_name, "example.com")
        self.assertEqual(result.record_type, "MX")
        self.assertEqual(result.canonical_name, "mail.example.com")
        self.assertEqual(result.records[0].value, "10 mx.example.com.")
        self.assertEqual(result.ttl_seconds, 120)
        self.assertEqual(backend.calls[-1][2], {
            "search": False, "lifetime": 2.0, "raise_on_no_answer": False,
        })

    def test_allowed_types_include_txt_and_cname(self):
        for record_type in ("TXT", "CNAME"):
            with self.subTest(record_type=record_type):
                resolver = DNSResolver(backend=_Backend(["value"]))
                self.assertEqual(resolver.resolve("example.com", record_type), ["value"])

    def test_no_answer_is_an_empty_structured_result(self):
        result = DNSResolver(backend=_Backend()).query("example.com", "TXT")
        self.assertEqual(result.records, ())
        self.assertIsNone(result.ttl_seconds)

    def test_disallowed_types_fail_before_backend_call(self):
        backend = _Backend(["203.0.113.2"])
        for record_type in ("A", "AAAA", "PTR", "ANY", ""):
            with self.subTest(record_type=record_type):
                with self.assertRaisesRegex(DNSResolverError, "dns_record_type_not_allowed"):
                    DNSResolver(backend=backend).query("example.com", record_type)
        self.assertEqual(backend.calls, [])

    def test_internal_and_invalid_names_fail_before_backend_call(self):
        backend = _Backend(["value"])
        invalid = (
            "localhost", "printer.local", "zone.internal", "host.example",
            "example.test", "example.invalid", "example.onion", "home.arpa",
            "127.0.0.1", "example..com", "*.example.com", "bad name.example",
        )
        for name in invalid:
            with self.subTest(name=name):
                with self.assertRaises(DNSResolverError):
                    DNSResolver(backend=backend).query(name, "TXT")
        self.assertEqual(backend.calls, [])

    def test_idn_names_are_normalized_to_ascii(self):
        backend = _Backend(["v=spf1 -all"], canonical="xn--bcher-kva.example.")
        result = DNSResolver(backend=backend).query("bücher.example.com", "TXT")
        self.assertEqual(backend.calls[0][0], "xn--bcher-kva.example.com.")
        self.assertEqual(result.query_name, "xn--bcher-kva.example.com")

    def test_record_count_and_bytes_are_bounded(self):
        with self.assertRaisesRegex(DNSResolverError, "dns_response_limit_exceeded"):
            DNSResolver(backend=_Backend(["one", "two"]), max_records=1).query(
                "example.com", "TXT")
        with self.assertRaisesRegex(DNSResolverError, "dns_response_limit_exceeded"):
            DNSResolver(backend=_Backend(["x" * 257]), max_response_bytes=256).query(
                "example.com", "TXT")

    def test_backend_errors_are_sanitized(self):
        backend = _Backend(fail=RuntimeError("resolver at 10.0.0.53 failed"))
        with self.assertRaisesRegex(DNSResolverError, "dns_lookup_unavailable") as caught:
            DNSResolver(backend=backend).query("example.com", "MX")
        self.assertNotIn("10.0.0.53", str(caught.exception))

    def test_resolver_limits_are_validated(self):
        for kwargs in (
            {"timeout_seconds": 0}, {"timeout_seconds": 11},
            {"max_records": 0}, {"max_records": 129},
            {"max_response_bytes": 255}, {"max_response_bytes": 65537},
        ):
            with self.subTest(kwargs=kwargs), self.assertRaises(ValueError):
                DNSResolver(**kwargs)


if __name__ == "__main__":
    unittest.main()
