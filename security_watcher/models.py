"""Stable domain records for canonical vulnerabilities and source advisories."""

from __future__ import annotations

from dataclasses import dataclass, field
from datetime import datetime, timezone
from hashlib import sha256
import json
import re
from typing import Any, Mapping
from uuid import NAMESPACE_URL, uuid5


CVE_ID = re.compile(r"CVE-[0-9]{4}-[0-9]{4,}", re.IGNORECASE)


def utc_now() -> str:
    return datetime.now(timezone.utc).isoformat(timespec="seconds").replace("+00:00", "Z")


def normalize_cve_id(value: str) -> str:
    if not isinstance(value, str) or not CVE_ID.fullmatch(value.strip()):
        raise ValueError("invalid_cve_id")
    return value.strip().upper()


def stable_advisory_id(source_id: str, external_key: str) -> str:
    """Keep the advisory identity independent of later CVE linking/content edits."""
    if not source_id or not external_key or len(source_id) > 80 or len(external_key) > 512:
        raise ValueError("invalid_advisory_identity")
    return str(uuid5(NAMESPACE_URL, f"47flare:security-watcher:{source_id}:{external_key}"))


def canonical_json(value: Any, *, max_bytes: int = 1_000_000) -> str:
    encoded = json.dumps(value, ensure_ascii=False, sort_keys=True, separators=(",", ":"),
                         allow_nan=False)
    if len(encoded.encode("utf-8")) > max_bytes:
        raise ValueError("source_payload_too_large")
    return encoded


@dataclass(frozen=True)
class Vulnerability:
    cve_id: str
    disclosed_at: str | None = None
    source_modified_at: str | None = None
    state: str = "PUBLISHED"

    def __post_init__(self):
        object.__setattr__(self, "cve_id", normalize_cve_id(self.cve_id))
        if self.state not in {"PUBLISHED", "REJECTED", "RESERVED", "UNKNOWN"}:
            raise ValueError("invalid_vulnerability_state")
        for value in (self.disclosed_at, self.source_modified_at):
            if value is not None and (not isinstance(value, str) or len(value) > 64):
                raise ValueError("invalid_vulnerability_timestamp")


@dataclass(frozen=True)
class Advisory:
    source_id: str
    external_key: str
    title: str
    summary: str = ""
    url: str | None = None
    disclosed_at: str | None = None
    source_published_at: str | None = None
    source_modified_at: str | None = None
    cve_ids: tuple[str, ...] = ()
    raw: Mapping[str, Any] = field(default_factory=dict, repr=False, compare=False)

    @property
    def advisory_id(self) -> str:
        return stable_advisory_id(self.source_id, self.external_key)

    @property
    def raw_json(self) -> str:
        return canonical_json(self.raw)

    @property
    def raw_sha256(self) -> str:
        return sha256(self.raw_json.encode("utf-8")).hexdigest()

    def __post_init__(self):
        if not self.source_id or len(self.source_id) > 80:
            raise ValueError("invalid_source_id")
        if not self.external_key or len(self.external_key) > 512:
            raise ValueError("invalid_advisory_identity")
        if not isinstance(self.title, str) or not self.title.strip() or len(self.title) > 2048:
            raise ValueError("invalid_advisory_title")
        if len(self.summary) > 100_000:
            raise ValueError("advisory_summary_too_large")
        for value in (self.disclosed_at, self.source_published_at, self.source_modified_at):
            if value is not None and (not isinstance(value, str) or len(value) > 64):
                raise ValueError("invalid_advisory_timestamp")
        if self.url is not None and (not self.url.startswith("https://") or len(self.url) > 2048):
            raise ValueError("invalid_advisory_url")
        object.__setattr__(self, "cve_ids", tuple(sorted({normalize_cve_id(v) for v in self.cve_ids})))


@dataclass(frozen=True)
class Product:
    product_id: str
    name: str
    vendor: str
    aliases: tuple[str, ...] = ()
    packages: tuple[tuple[str, str], ...] = ()  # (ecosystem, package name)
    cpe_prefixes: tuple[str, ...] = ()  # exact CPE vendor:product identifiers


DEFAULT_PRODUCTS = (
    Product("debian", "Debian", "Debian Project", ("debian linux",), (("debian", "linux"),), ("debian:debian_linux",)),
    Product("ubuntu", "Ubuntu", "Canonical", ("ubuntu linux",), (("ubuntu", "linux"),), ("canonical:ubuntu_linux",)),
    Product("proxmox-ve", "Proxmox VE", "Proxmox Server Solutions", ("proxmox", "pve"), (), ("proxmox:virtual_environment",)),
    Product("freebsd", "FreeBSD", "The FreeBSD Project", ("freebsd os",), (), ("freebsd:freebsd",)),
    Product("opnsense", "OPNsense", "Deciso", ("opnsense firewall",), (), ("opnsense:opnsense",)),
    Product("stalwart", "Stalwart Mail Server", "Stalwart Labs", ("stalwart",), (), ("stalwartlabs:stalwart_mail_server",)),
    Product("apache-http-server", "Apache HTTP Server", "Apache Software Foundation", ("httpd", "apache httpd"), (("debian", "apache2"), ("ubuntu", "apache2")), ("apache:http_server",)),
    Product("caddy", "Caddy", "Caddy project", ("caddy server",), (("debian", "caddy"), ("ubuntu", "caddy")), ("caddyserver:caddy",)),
    Product("nginx", "Nginx", "F5, Inc.", ("nginx web server",), (("debian", "nginx"), ("ubuntu", "nginx")), ("nginx:nginx", "f5:nginx")),
    Product("php", "PHP", "PHP Group", ("php interpreter",), (("debian", "php8.2"), ("debian", "php8.3"), ("debian", "php8.4"), ("ubuntu", "php8.1"), ("ubuntu", "php8.2"), ("ubuntu", "php8.3"), ("ubuntu", "php8.4")), ("php:php",)),
    Product("mariadb", "MariaDB", "MariaDB Foundation", ("mariadb server",), (("debian", "mariadb"), ("debian", "mariadb-10.11"), ("ubuntu", "mariadb"), ("ubuntu", "mariadb-10.11")), ("mariadb:mariadb",)),
    Product("openssl", "OpenSSL", "OpenSSL Software Foundation", ("openssl library",), (("debian", "openssl"), ("ubuntu", "openssl")), ("openssl:openssl",)),
    Product("openssh", "OpenSSH", "OpenBSD project", ("openssh portable",), (("debian", "openssh"), ("debian", "openssh-server"), ("ubuntu", "openssh"), ("ubuntu", "openssh-server")), ("openbsd:openssh",)),
    Product("linux-kernel", "Linux Kernel", "Linux kernel community", ("linux kernel", "kernel.org"), (("debian", "linux"), ("debian", "linux-signed-amd64"), ("ubuntu", "linux"), ("ubuntu", "linux-hwe")), ("linux:linux_kernel",)),
)
