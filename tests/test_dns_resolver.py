import socket
import struct
import unittest
import time

from domain_watcher.dns_resolver import DNSMalformedResponse, DNSNXDOMAIN, DNSResolutionError, SystemDNSResolver


def txt_response(query, records, *, flags=0x8180):
    qname_end = 12
    while query[qname_end]:
        qname_end += query[qname_end] + 1
    qname_end += 5
    answers = bytearray()
    for chunks in records:
        rdata = b"".join(bytes([len(chunk)]) + chunk for chunk in chunks)
        answers += b"\xc0\x0c" + struct.pack("!HHIH", 16, 1, 30, len(rdata)) + rdata
    return (struct.pack("!HHHHHH", struct.unpack_from("!H", query)[0], flags,
                        1, len(records), 0, 0) + query[12:qname_end] + answers)


def read_question(query):
    labels, offset = [], 12
    while query[offset]:
        size = query[offset]; offset += 1
        labels.append(query[offset:offset + size].decode("ascii")); offset += size
    offset += 1
    qtype = struct.unpack_from("!H", query, offset)[0]
    return ".".join(labels).lower(), qtype, offset + 4


def name_wire(name):
    return b"".join(bytes([len(label)]) + label.encode("ascii") for label in name.split(".")) + b"\0"


def alias_response(query):
    name, qtype, question_end = read_question(query)
    answers = b""
    if name == "alias.example.test":
        target = name_wire("target.example.test")
        answers = b"\xc0\x0c" + struct.pack("!HHIH", 5, 1, 30, len(target)) + target
    elif name == "target.example.test" and qtype == 1:
        raw = bytes((93, 184, 216, 34))
        answers = b"\xc0\x0c" + struct.pack("!HHIH", 1, 1, 30, len(raw)) + raw
    count = 1 if answers else 0
    return (struct.pack("!HHHHHH", struct.unpack_from("!H", query)[0], 0x8180,
                        1, count, 0, 0) + query[12:question_end] + answers)


class FakeSocket:
    def __init__(self, response_factory):
        self.response_factory = response_factory
    def __enter__(self): return self
    def __exit__(self, *_args): return False
    def settimeout(self, _timeout): pass
    def sendto(self, query, _target): self.query = query
    def recvfrom(self, _max_bytes): return self.response_factory(self.query), ("192.0.2.53", 53)


class DNSResolverTests(unittest.TestCase):
    def resolver(self, response_factory):
        return SystemDNSResolver(nameservers=["192.0.2.53"],
            socket_factory=lambda *_args: FakeSocket(response_factory))

    def test_txt_records_concatenate_chunks_and_keep_multiple_answers(self):
        response = self.resolver(lambda query: txt_response(query, [
            [b"47flare-verification=", b"sample-token"], [b"unrelated=value"]]))
        self.assertEqual(response.txt_records("_47flare-verification.example.test"),
                         ("47flare-verification=sample-token", "unrelated=value"))

    def test_nxdomain_is_distinguished(self):
        response = self.resolver(lambda query: txt_response(query, [], flags=0x8183))
        with self.assertRaises(DNSNXDOMAIN):
            response.txt_records("missing.example.test")

    def test_malformed_packet_is_rejected(self):
        response = self.resolver(lambda _query: b"short")
        with self.assertRaises(DNSMalformedResponse):
            response.txt_records("example.test")

    def test_timeout_is_bounded_and_reported(self):
        class TimeoutSocket(FakeSocket):
            def recvfrom(self, _size): raise socket.timeout("timed out")
        response = SystemDNSResolver(nameservers=["192.0.2.53"],
            socket_factory=lambda *_args: TimeoutSocket(lambda q: q), timeout=0.2)
        with self.assertRaises(DNSResolutionError):
            response.txt_records("example.test")

    def test_timeout_budget_is_shared_across_resolvers_and_address_families(self):
        class SlowTimeoutSocket(FakeSocket):
            def __init__(self, response_factory):
                super().__init__(response_factory)
                self.timeout = 0
            def settimeout(self, timeout): self.timeout = timeout
            def recvfrom(self, _size):
                time.sleep(self.timeout + 0.01)
                raise socket.timeout("resolver unavailable")

        resolver = SystemDNSResolver(nameservers=["192.0.2.53", "192.0.2.54", "192.0.2.55"],
            socket_factory=lambda *_args: SlowTimeoutSocket(lambda q: q), timeout=0.15)
        started = time.monotonic()
        with self.assertRaises(DNSResolutionError):
            resolver.resolve_with_timeout("example.test", 443, 0.15)
        self.assertLess(time.monotonic() - started, 0.35)

    def test_literal_address_resolution_does_not_query_external_dns(self):
        resolver = SystemDNSResolver(nameservers=["192.0.2.53"])
        self.assertEqual(resolver.resolve("93.184.216.34", 443), ("93.184.216.34",))

    def test_a_and_aaaa_resolution_follows_cname_chain(self):
        resolver = self.resolver(alias_response)
        self.assertEqual(resolver.resolve("alias.example.test", 443), ("93.184.216.34",))


if __name__ == "__main__":
    unittest.main()
