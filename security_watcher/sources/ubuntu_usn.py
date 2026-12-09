"""Ubuntu USN rolling feed plus Canonical's structured OpenVEX records."""

from __future__ import annotations

from datetime import timezone
from email.utils import parsedate_to_datetime
import json
import re
from urllib.parse import parse_qsl
from xml.etree import ElementTree as ET

from ..models import normalize_cve_id
from .http import SafeHTTPClient


SOURCE_ID = "ubuntu-usn"
FEED_URL = "https://ubuntu.com/security/notices/rss.xml"
FEED_HOSTS = frozenset({"ubuntu.com"})
VEX_HOSTS = frozenset({"raw.githubusercontent.com"})
VEX_URL = "https://raw.githubusercontent.com/canonical/ubuntu-security-notices/main/vex/usn/{key}.json"
MAX_FEED_BYTES = 1_000_000
MAX_VEX_BYTES = 500_000
MAX_FEED_ITEMS = 100
MAX_STATEMENTS = 500
MAX_PRODUCTS_PER_STATEMENT = 10_000
NOTICE_ID = re.compile(r"USN-[0-9]{1,6}-[0-9]{1,2}")
PACKAGE = re.compile(r"^[A-Za-z0-9][A-Za-z0-9+_.-]{0,254}$")
VERSION = re.compile(r"^[^\s?@/#]{1,256}$")
DISTRO = re.compile(r"^[A-Za-z0-9][A-Za-z0-9+_.-]{0,100}(?:/[A-Za-z0-9][A-Za-z0-9+_.-]{0,100})?$")
PURL = re.compile(r"^pkg:deb/ubuntu/([^@/?]{1,255})@([^@/?]{1,256})\?(.{1,1024})$")


def _iso_timestamp(value, *, field):
    if not isinstance(value, str) or not 1 <= len(value) <= 64:
        raise ValueError(f"ubuntu_usn_{field}_invalid")
    try:
        parsed = parsedate_to_datetime(value)
    except (TypeError, ValueError, OverflowError):
        try:
            from datetime import datetime
            parsed = datetime.fromisoformat(value.replace("Z", "+00:00"))
        except (TypeError, ValueError, OverflowError):
            raise ValueError(f"ubuntu_usn_{field}_invalid") from None
    if parsed.tzinfo is None:
        raise ValueError(f"ubuntu_usn_{field}_timezone_missing")
    return parsed.astimezone(timezone.utc).isoformat().replace("+00:00", "Z")


def parse_usn_feed(payload):
    """Parse the bounded RSS index; links and notice IDs are fixed to Canonical."""
    if not isinstance(payload, bytes) or len(payload) > MAX_FEED_BYTES:
        raise ValueError("ubuntu_usn_feed_invalid")
    if b"<!DOCTYPE" in payload.upper() or b"<!ENTITY" in payload.upper():
        raise ValueError("ubuntu_usn_feed_dtd_refused")
    try:
        root = ET.fromstring(payload)
    except ET.ParseError:
        raise ValueError("ubuntu_usn_feed_xml_invalid") from None
    if root.tag != "rss":
        raise ValueError("ubuntu_usn_feed_root_invalid")
    channel = root.find("channel")
    items = channel.findall("item") if channel is not None else []
    if len(items) > MAX_FEED_ITEMS:
        raise ValueError("ubuntu_usn_feed_too_many_items")
    rows = []
    seen = set()
    for item in items:
        title = item.findtext("title") or ""
        link = item.findtext("link") or ""
        match = re.match(r"^(USN-[0-9]{1,6}-[0-9]{1,2}):\s*(.{1,1900})$", title.strip())
        if not match:
            raise ValueError("ubuntu_usn_feed_title_invalid")
        external_key, display_title = match.groups()
        if not NOTICE_ID.fullmatch(external_key) or external_key in seen:
            raise ValueError("ubuntu_usn_feed_id_invalid")
        if link != f"https://ubuntu.com/security/notices/{external_key}":
            raise ValueError("ubuntu_usn_feed_link_invalid")
        published = _iso_timestamp(item.findtext("pubDate"), field="feed_date")
        seen.add(external_key)
        rows.append({"advisory_id": external_key, "title": f"{external_key}: {display_title.strip()}"[:2048],
                     "url": link, "source_published_at": published})
    return rows


def _parse_ubuntu_purl(value):
    if not isinstance(value, str) or len(value) > 2048:
        raise ValueError("ubuntu_usn_purl_invalid")
    match = PURL.fullmatch(value)
    if not match:
        raise ValueError("ubuntu_usn_purl_invalid")
    name, version, query = match.groups()
    if not PACKAGE.fullmatch(name) or not VERSION.fullmatch(version):
        raise ValueError("ubuntu_usn_purl_invalid")
    try:
        pairs = parse_qsl(query, keep_blank_values=False, strict_parsing=True,
                          max_num_fields=8, separator="&")
    except ValueError:
        raise ValueError("ubuntu_usn_purl_query_invalid") from None
    if len({key for key, _value in pairs}) != len(pairs):
        raise ValueError("ubuntu_usn_purl_query_duplicate")
    values = dict(pairs)
    distro = values.get("distro", "")
    if not DISTRO.fullmatch(distro):
        raise ValueError("ubuntu_usn_purl_distro_invalid")
    return {"package_name": name, "fixed_version": version, "release_name": distro,
            "purl": value}


def parse_usn_vex(value, external_key):
    """Validate one Canonical OpenVEX USN document and retain exact CVE statement scopes."""
    if not isinstance(external_key, str) or not NOTICE_ID.fullmatch(external_key):
        raise ValueError("ubuntu_usn_id_invalid")
    if not isinstance(value, dict):
        raise ValueError("ubuntu_usn_vex_invalid")
    expected_id = ("https://github.com/canonical/ubuntu-security-notices/blob/main/"
                   f"vex/usn/{external_key}")
    if (value.get("@context") not in ("https://openvex.dev/ns/v0.1.0",
                                       "https://openvex.dev/ns/v0.2.0")
            or value.get("@id") != expected_id or value.get("author") != "Canonical Ltd."
            or type(value.get("version")) is not int or value["version"] < 1):
        raise ValueError("ubuntu_usn_vex_metadata_invalid")
    modified = _iso_timestamp(value.get("timestamp"), field="vex_timestamp")
    source_statements = value.get("statements")
    if not isinstance(source_statements, list) or not source_statements or len(source_statements) > MAX_STATEMENTS:
        raise ValueError("ubuntu_usn_vex_statements_invalid")
    statements = []
    all_cves = set()
    descriptions = set()
    for statement in source_statements:
        if not isinstance(statement, dict) or statement.get("status") != "fixed":
            raise ValueError("ubuntu_usn_vex_status_invalid")
        vulnerability = statement.get("vulnerability")
        if (not isinstance(vulnerability, dict) or vulnerability.get("name") != external_key
                or vulnerability.get("@id") != f"https://ubuntu.com/security/notices/{external_key}"):
            raise ValueError("ubuntu_usn_vex_vulnerability_invalid")
        aliases = vulnerability.get("aliases", [])
        if not isinstance(aliases, list) or len(aliases) > 500:
            raise ValueError("ubuntu_usn_vex_aliases_invalid")
        cves = set()
        for alias in aliases:
            try:
                cves.add(normalize_cve_id(alias))
            except ValueError:
                continue
        all_cves.update(cves)
        description = vulnerability.get("description", "")
        if not isinstance(description, str) or len(description) > 100_000:
            raise ValueError("ubuntu_usn_vex_description_invalid")
        if description.strip():
            descriptions.add(description.strip())
        products = statement.get("products")
        if not isinstance(products, list) or len(products) > MAX_PRODUCTS_PER_STATEMENT:
            raise ValueError("ubuntu_usn_vex_products_invalid")
        parsed_products = [_parse_ubuntu_purl(product.get("@id") if isinstance(product, dict) else None)
                           for product in products]
        statement_date = _iso_timestamp(statement.get("timestamp"), field="statement_timestamp")
        statements.append({"cve_ids": sorted(cves), "timestamp": statement_date,
                           "status_notes": str(statement.get("status_notes") or "")[:5000],
                           "products": parsed_products})
    return {"advisory_id": external_key, "source_modified_at": modified,
            "version": value["version"],
            "cve_ids": sorted(all_cves), "summary": "\n\n".join(sorted(descriptions))[:20_000],
            "statements": statements}


class UbuntuUSNVEXSource:
    source_id = SOURCE_ID

    def __init__(self, http=None):
        self.http = http or SafeHTTPClient()
        self.last_response_bytes = 0
        self.total_response_bytes = 0

    def fetch_feed(self, *, etag=None, last_modified=None):
        headers = {"Accept": "application/rss+xml, application/xml;q=0.9"}
        if isinstance(etag, str) and 0 < len(etag) <= 512:
            headers["If-None-Match"] = etag
        if isinstance(last_modified, str) and 0 < len(last_modified) <= 128:
            headers["If-Modified-Since"] = last_modified
        response = self.http.get(SOURCE_ID, FEED_URL, allowed_hosts=FEED_HOSTS,
            max_bytes=MAX_FEED_BYTES, timeout=20, headers=headers,
            allow_not_modified=bool(etag or last_modified))
        self.last_response_bytes = len(response.body)
        self.total_response_bytes += self.last_response_bytes
        new_etag = response.headers.get("ETag") or etag
        new_modified = response.headers.get("Last-Modified") or last_modified
        if response.status == 304:
            return None, new_etag, new_modified
        try:
            rows = parse_usn_feed(response.body)
        except ValueError as exc:
            raise FeedError(SOURCE_ID, str(exc)) from None
        return rows, new_etag, new_modified

    def fetch_vex(self, external_key):
        if not isinstance(external_key, str) or not NOTICE_ID.fullmatch(external_key):
            raise FeedError(SOURCE_ID, "ubuntu_usn_id_invalid")
        url = VEX_URL.format(key=external_key)
        value, response = self.http.get_json(SOURCE_ID, url,
            allowed_hosts=VEX_HOSTS, max_bytes=MAX_VEX_BYTES, timeout=20)
        self.last_response_bytes = len(response.body)
        self.total_response_bytes += self.last_response_bytes
        try:
            return parse_usn_vex(value, external_key), value
        except ValueError as exc:
            raise FeedError(SOURCE_ID, str(exc)) from None
