"""Bounded DNS TXT/A/AAAA resolver using the configured Linux resolv.conf."""
from __future__ import annotations

import ipaddress
import secrets
import socket
import struct
from time import monotonic
from typing import Callable


class DNSResolutionError(socket.gaierror):
    """Resolver failure; a monitor may report this as a target DNS error."""


class DNSNXDOMAIN(DNSResolutionError):
    pass


class DNSMalformedResponse(DNSResolutionError):
    pass


class SystemDNSResolver:
    """Small system-resolver client with bounded UDP and TCP truncation fallback.

    The resolver reads only nameserver addresses from the configured resolv.conf;
    it does not follow search domains, issue shell commands, or use public DNS
    providers hard-coded by the plugin.
    """
    TYPES = {"A": 1, "AAAA": 28, "TXT": 16}

    def __init__(self, resolv_conf_path="/etc/resolv.conf", *, nameservers=None,
                 timeout=2.0, socket_factory: Callable = socket.socket):
        if timeout <= 0 or timeout > 10:
            raise ValueError("DNS timeout must be between 0 and 10 seconds")
        self.timeout = float(timeout)
        self.socket_factory = socket_factory
        self.nameservers = tuple(nameservers or self._read_nameservers(resolv_conf_path))[:6]
        if not self.nameservers:
            raise DNSResolutionError("no configured DNS resolver")
        for item in self.nameservers:
            try:
                ipaddress.ip_address(item)
            except ValueError as exc:
                raise ValueError("nameserver must be an IP address") from exc

    @staticmethod
    def _read_nameservers(path):
        try:
            with open(path, "r", encoding="ascii") as stream:
                return tuple(line.split()[1] for line in stream
                             if line.lstrip().startswith("nameserver") and len(line.split()) >= 2)
        except OSError as exc:
            raise DNSResolutionError("configured resolver file unavailable") from exc

    @staticmethod
    def _qname(name):
        name = name.rstrip(".")
        if not name or len(name) > 253:
            raise ValueError("invalid DNS query name")
        try:
            labels = name.encode("idna").decode("ascii").split(".")
        except UnicodeError as exc:
            raise ValueError("invalid DNS query name") from exc
        encoded = bytearray()
        for label in labels:
            raw = label.encode("ascii")
            if not raw or len(raw) > 63:
                raise ValueError("invalid DNS label")
            encoded.append(len(raw))
            encoded.extend(raw)
        encoded.append(0)
        return bytes(encoded), ".".join(label.lower() for label in labels)

    def _packet(self, name, qtype):
        encoded, canonical = self._qname(name)
        txid = secrets.randbits(16)
        query = struct.pack("!HHHHHH", txid, 0x0100, 1, 0, 0, 0)
        query += encoded + struct.pack("!HH", self.TYPES[qtype], 1)
        return txid, canonical, query

    def _remaining(self, deadline):
        remaining = deadline - monotonic()
        if remaining <= 0:
            raise socket.timeout("DNS request deadline exceeded")
        return remaining

    def _query(self, name, qtype, deadline):
        txid, canonical, query = self._packet(name, qtype)
        errors = []
        for resolver in self.nameservers:
            try:
                response = self._exchange(resolver, query, deadline)
                rcode, answers = self._parse(response, txid, canonical, self.TYPES[qtype])
                if rcode == 3:
                    raise DNSNXDOMAIN(-2, "DNS name does not exist")
                if rcode == 0:
                    return answers
                errors.append(DNSResolutionError(rcode, f"DNS response code {rcode}"))
            except DNSNXDOMAIN:
                raise
            except (OSError, DNSResolutionError, ValueError) as exc:
                errors.append(exc)
        if errors and all(isinstance(err, DNSMalformedResponse) for err in errors):
            raise DNSMalformedResponse(-1, "malformed DNS response")
        raise DNSResolutionError(-1, "DNS resolvers unavailable")

    def _exchange(self, resolver, query, deadline):
        address = ipaddress.ip_address(resolver)
        family = socket.AF_INET6 if address.version == 6 else socket.AF_INET
        target = (resolver, 53, 0, 0) if family == socket.AF_INET6 else (resolver, 53)
        with self.socket_factory(family, socket.SOCK_DGRAM) as sock:
            sock.settimeout(self._remaining(deadline))
            sock.sendto(query, target)
            sock.settimeout(self._remaining(deadline))
            response, source = sock.recvfrom(65535)
        try:
            if ipaddress.ip_address(source[0]) != address:
                raise DNSMalformedResponse(-1, "DNS response source mismatch")
        except (IndexError, ValueError) as exc:
            raise DNSMalformedResponse(-1, "invalid DNS response source") from exc
        if len(response) < 12:
            raise DNSMalformedResponse(-1, "short DNS response")
        flags = struct.unpack_from("!H", response, 2)[0]
        if flags & 0x0200:
            return self._tcp_exchange(family, target, query, deadline)
        return response

    def _tcp_exchange(self, family, target, query, deadline):
        with self.socket_factory(family, socket.SOCK_STREAM) as sock:
            sock.settimeout(self._remaining(deadline))
            sock.connect(target)
            sock.settimeout(self._remaining(deadline))
            sock.sendall(struct.pack("!H", len(query)) + query)
            size = struct.unpack("!H", self._recv_exact(sock, 2, deadline))[0]
            if size < 12:
                raise DNSMalformedResponse(-1, "short DNS TCP response")
            return self._recv_exact(sock, size, deadline)

    def _recv_exact(self, sock, size, deadline):
        data = bytearray()
        while len(data) < size:
            sock.settimeout(self._remaining(deadline))
            chunk = sock.recv(size - len(data))
            if not chunk:
                raise DNSMalformedResponse(-1, "truncated DNS TCP response")
            data.extend(chunk)
        return bytes(data)

    @classmethod
    def _read_name(cls, packet, offset):
        labels, visited, cursor, next_offset = [], set(), offset, None
        for _ in range(128):
            if cursor >= len(packet):
                raise DNSMalformedResponse(-1, "DNS name exceeds packet")
            length = packet[cursor]
            if length & 0xC0 == 0xC0:
                if cursor + 1 >= len(packet):
                    raise DNSMalformedResponse(-1, "truncated DNS pointer")
                pointer = ((length & 0x3F) << 8) | packet[cursor + 1]
                if pointer >= cursor or pointer in visited:
                    raise DNSMalformedResponse(-1, "invalid DNS compression pointer")
                visited.add(pointer)
                if next_offset is None:
                    next_offset = cursor + 2
                cursor = pointer
                continue
            if length & 0xC0:
                raise DNSMalformedResponse(-1, "unsupported DNS label encoding")
            cursor += 1
            if length == 0:
                return ".".join(labels).lower(), next_offset if next_offset is not None else cursor
            if length > 63 or cursor + length > len(packet):
                raise DNSMalformedResponse(-1, "malformed DNS label")
            try:
                labels.append(packet[cursor:cursor + length].decode("ascii").lower())
            except UnicodeDecodeError as exc:
                raise DNSMalformedResponse(-1, "non-ASCII DNS label") from exc
            cursor += length
        raise DNSMalformedResponse(-1, "DNS compression loop")

    @classmethod
    def _parse(cls, packet, expected_id, expected_name, expected_type):
        if len(packet) < 12:
            raise DNSMalformedResponse(-1, "short DNS response")
        txid, flags, qdcount, ancount, nscount, arcount = struct.unpack_from("!HHHHHH", packet)
        if txid != expected_id or not flags & 0x8000 or (flags >> 11) & 0xF:
            raise DNSMalformedResponse(-1, "unexpected DNS response")
        offset = 12
        if qdcount != 1:
            raise DNSMalformedResponse(-1, "DNS response must contain one question")
        for _ in range(qdcount):
            qname, offset = cls._read_name(packet, offset)
            if offset + 4 > len(packet):
                raise DNSMalformedResponse(-1, "truncated DNS question")
            qtype, qclass = struct.unpack_from("!HH", packet, offset)
            offset += 4
            if qname != expected_name or qclass != 1 or qtype != expected_type:
                raise DNSMalformedResponse(-1, "DNS question mismatch")
        answers = []
        for _ in range(ancount + nscount + arcount):
            owner, offset = cls._read_name(packet, offset)
            if offset + 10 > len(packet):
                raise DNSMalformedResponse(-1, "truncated DNS resource record")
            rrtype, rrclass, _ttl, size = struct.unpack_from("!HHIH", packet, offset)
            offset += 10
            end = offset + size
            if end > len(packet):
                raise DNSMalformedResponse(-1, "DNS record exceeds packet")
            if rrclass == 1 and owner == expected_name and rrtype in (1, 5, 16, 28):
                raw = packet[offset:end]
                if rrtype == 1:
                    if len(raw) != 4:
                        raise DNSMalformedResponse(-1, "malformed IPv4 record")
                    answers.append(("A", str(ipaddress.IPv4Address(raw))))
                elif rrtype == 28:
                    if len(raw) != 16:
                        raise DNSMalformedResponse(-1, "malformed IPv6 record")
                    answers.append(("AAAA", str(ipaddress.IPv6Address(raw))))
                elif rrtype == 5:
                    target, consumed = cls._read_name(packet, offset)
                    if consumed != end:
                        raise DNSMalformedResponse(-1, "malformed CNAME record")
                    answers.append(("CNAME", target))
                else:
                    parts, index = [], 0
                    while index < len(raw):
                        length = raw[index]
                        index += 1
                        if index + length > len(raw):
                            raise DNSMalformedResponse(-1, "malformed TXT character string")
                        parts.append(raw[index:index + length])
                        index += length
                    try:
                        answers.append(("TXT", b"".join(parts).decode("utf-8")))
                    except UnicodeDecodeError as exc:
                        raise DNSMalformedResponse(-1, "TXT record is not UTF-8") from exc
            offset = end
        if offset > len(packet):
            raise DNSMalformedResponse(-1, "DNS parser exceeded packet")
        return flags & 0xF, answers

    def txt_records(self, fqdn):
        deadline = monotonic() + self.timeout
        return tuple(value for kind, value in self._follow(fqdn, "TXT", deadline=deadline)
                     if kind == "TXT")

    def _follow(self, name, qtype, seen=(), depth=0, deadline=None):
        if depth > 8:
            raise DNSMalformedResponse(-1, "DNS alias chain too long")
        deadline = deadline if deadline is not None else monotonic() + self.timeout
        _encoded, canonical = self._qname(name)
        if canonical in seen:
            raise DNSMalformedResponse(-1, "DNS alias loop")
        answers = self._query(canonical, qtype, deadline)
        direct = [(kind, value) for kind, value in answers if kind == qtype]
        aliases = [value for kind, value in answers if kind == "CNAME"]
        if aliases and not direct:
            return self._follow(aliases[0], qtype, (*seen, canonical), depth + 1, deadline)
        return direct

    def resolve(self, hostname, port):
        return self.resolve_with_timeout(hostname, port, self.timeout)

    def resolve_with_timeout(self, hostname, port, timeout):
        del port
        try:
            return (str(ipaddress.ip_address(hostname.strip("[]"))),)
        except ValueError:
            pass
        try:
            budget = min(self.timeout, float(timeout))
        except (TypeError, ValueError) as exc:
            raise ValueError("DNS timeout must be numeric") from exc
        if budget <= 0:
            raise socket.timeout("DNS request deadline exceeded")
        deadline = monotonic() + budget
        addresses = []
        for qtype in ("A", "AAAA"):
            try:
                addresses.extend(value for _kind, value in
                                 self._follow(hostname, qtype, deadline=deadline))
            except DNSNXDOMAIN:
                if not addresses:
                    raise
        if not addresses:
            raise DNSResolutionError(-2, "DNS name has no A/AAAA records")
        return tuple(dict.fromkeys(addresses))
