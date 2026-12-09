"""Ubuntu USN rolling feed plus Canonical's structured OpenVEX records."""

from __future__ import annotations

from datetime import timezone
from email.utils import parsedate_to_datetime
from hashlib import sha1
import base64
import binascii
import json
import re
from urllib.parse import parse_qsl
from xml.etree import ElementTree as ET

from ..models import normalize_cve_id
from .http import FeedError, SafeHTTPClient


SOURCE_ID = "ubuntu-usn"
FEED_URL = "https://ubuntu.com/security/notices/rss.xml"
FEED_HOSTS = frozenset({"ubuntu.com"})
VEX_HOSTS = frozenset({"raw.githubusercontent.com"})
INDEX_HOSTS = frozenset({"api.github.com"})
VEX_URL = "https://raw.githubusercontent.com/canonical/ubuntu-security-notices/main/vex/usn/{key}.json"
VEX_DIRECTORY_URL = "https://api.github.com/repos/canonical/ubuntu-security-notices/contents/vex?ref=main"
TREE_URL = "https://api.github.com/repos/canonical/ubuntu-security-notices/git/trees/{sha}"
BLOB_URL = "https://api.github.com/repos/canonical/ubuntu-security-notices/git/blobs/{sha}"
MAX_FEED_BYTES = 1_000_000
MAX_VEX_BYTES = 2_000_000
MAX_BLOB_API_BYTES = 3_000_000
MAX_FEED_ITEMS = 100
MAX_STATEMENTS = 500
MAX_PRODUCTS_PER_STATEMENT = 10_000
MAX_INDEX_BYTES = 8_000_000
MAX_INDEX_ITEMS = 10_000
NOTICE_ID = re.compile(r"USN-[0-9]{1,6}-[0-9]{1,2}")
SHA1 = re.compile(r"^[0-9a-f]{40}$")
PACKAGE = re.compile(r"^[A-Za-z0-9][A-Za-z0-9+_.-]{0,254}$")
VERSION = re.compile(r"^[^\s?@/#]{1,256}$")
DISTRO = re.compile(r"^[A-Za-z0-9][A-Za-z0-9+_.-]{0,100}(?:/[A-Za-z0-9][A-Za-z0-9+_.-]{0,100})?$")
PURL = re.compile(r"^pkg:deb/ubuntu/([^@/?]{1,255})@([^@/?]{1,256})\?(.{1,1024})$")


def parse_usn_index(directory, tree):
    """Validate the immutable GitHub tree listing for Canonical's USN VEX archive."""
    if not isinstance(directory, list) or len(directory) > 20:
        raise ValueError("ubuntu_usn_index_directory_invalid")
    usn_dir = [item for item in directory if isinstance(item, dict) and item.get("name") == "usn"]
    if len(usn_dir) != 1 or usn_dir[0].get("type") != "dir" or not SHA1.fullmatch(usn_dir[0].get("sha", "")):
        raise ValueError("ubuntu_usn_index_directory_invalid")
    if (not isinstance(tree, dict) or tree.get("truncated") is not False
            or tree.get("sha") != usn_dir[0]["sha"]):
        raise ValueError("ubuntu_usn_index_truncated")
    entries = tree.get("tree")
    if not isinstance(entries, list) or not 1 <= len(entries) <= MAX_INDEX_ITEMS:
        raise ValueError("ubuntu_usn_index_entries_invalid")
    rows = []
    seen = set()
    for entry in entries:
        if (not isinstance(entry, dict) or entry.get("type") != "blob"
                or not isinstance(entry.get("path"), str)
                or not isinstance(entry.get("sha"), str) or not SHA1.fullmatch(entry["sha"])):
            raise ValueError("ubuntu_usn_index_entry_invalid")
        name = entry["path"]
        if not name.endswith(".json"):
            raise ValueError("ubuntu_usn_index_filename_invalid")
        external_key = name[:-5]
        if (not NOTICE_ID.fullmatch(external_key) or external_key in seen
                or type(entry.get("size")) is not int or not 0 < entry["size"] <= MAX_VEX_BYTES):
            raise ValueError("ubuntu_usn_index_entry_invalid")
        seen.add(external_key)
        rows.append({"advisory_id": external_key, "blob_sha": entry["sha"],
            "title": external_key, "url": f"https://ubuntu.com/security/notices/{external_key}",
            "source_published_at": None})
    rows.sort(key=lambda row: row["advisory_id"])
    return usn_dir[0]["sha"], rows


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

    def fetch_vex(self, external_key, *, expected_sha=None):
        if not isinstance(external_key, str) or not NOTICE_ID.fullmatch(external_key):
            raise FeedError(SOURCE_ID, "ubuntu_usn_id_invalid")
        if expected_sha is not None and (not isinstance(expected_sha, str)
                or not SHA1.fullmatch(expected_sha)):
            raise FeedError(SOURCE_ID, "ubuntu_usn_blob_sha_invalid")
        url = VEX_URL.format(key=external_key)
        response = self.http.get(SOURCE_ID, url,
            allowed_hosts=VEX_HOSTS, max_bytes=MAX_VEX_BYTES, timeout=20,
            headers={"Accept": "application/json"})
        self.last_response_bytes = len(response.body)
        self.total_response_bytes += self.last_response_bytes
        body = response.body
        if expected_sha is not None:
            object_header = b"blob " + str(len(body)).encode("ascii") + b"\0"
            if sha1(object_header + body).hexdigest() != expected_sha:
                # The mutable /main/ URL can advance between index and detail
                # requests. Fetch the exact immutable Git object before retrying
                # the whole worker interval; normal reads still use raw hosting.
                blob, blob_response = self.http.get_json(SOURCE_ID,
                    BLOB_URL.format(sha=expected_sha), allowed_hosts=INDEX_HOSTS,
                    max_bytes=MAX_BLOB_API_BYTES, timeout=20,
                    headers={"Accept": "application/vnd.github+json"})
                self.last_response_bytes += len(blob_response.body)
                self.total_response_bytes += len(blob_response.body)
                if (not isinstance(blob, dict) or blob.get("sha") != expected_sha
                        or blob.get("encoding") != "base64"
                        or not isinstance(blob.get("content"), str)
                        or not isinstance(blob.get("size"), int)
                        or blob["size"] < 0 or blob["size"] > MAX_VEX_BYTES):
                    raise FeedError(SOURCE_ID, "ubuntu_usn_blob_invalid")
                try:
                    encoded_content = blob["content"].replace("\r", "").replace("\n", "")
                    exact_body = base64.b64decode(encoded_content, validate=True)
                except (binascii.Error, ValueError):
                    raise FeedError(SOURCE_ID, "ubuntu_usn_blob_invalid") from None
                if (len(exact_body) != blob["size"]
                        or sha1(b"blob " + str(len(exact_body)).encode("ascii")
                                + b"\0" + exact_body).hexdigest() != expected_sha):
                    raise FeedError(SOURCE_ID, "ubuntu_usn_blob_sha_mismatch")
                body = exact_body
        try:
            value = json.loads(body.decode("utf-8"))
        except (UnicodeDecodeError, ValueError):
            raise FeedError(SOURCE_ID, "json_invalid") from None
        try:
            return parse_usn_vex(value, external_key), value
        except ValueError as exc:
            raise FeedError(SOURCE_ID, str(exc)) from None

    def fetch_index(self, *, etag=None):
        headers = {"Accept": "application/vnd.github+json"}
        if isinstance(etag, str) and 0 < len(etag) <= 512:
            headers["If-None-Match"] = etag
        response = self.http.get(SOURCE_ID, VEX_DIRECTORY_URL,
            allowed_hosts=INDEX_HOSTS, max_bytes=100_000, timeout=20,
            headers=headers, allow_not_modified=bool(etag))
        self.last_response_bytes = len(response.body)
        self.total_response_bytes += self.last_response_bytes
        new_etag = response.headers.get("ETag") or etag
        if response.status == 304:
            return None, None, new_etag
        try:
            directory = json.loads(response.body.decode("utf-8"))
        except (UnicodeDecodeError, ValueError):
            raise FeedError(SOURCE_ID, "ubuntu_usn_index_directory_invalid") from None
        tree_sha = None
        if isinstance(directory, list):
            candidates = [item for item in directory if isinstance(item, dict) and item.get("name") == "usn"]
            if len(candidates) == 1:
                tree_sha = candidates[0].get("sha")
        if not isinstance(tree_sha, str) or not SHA1.fullmatch(tree_sha):
            raise FeedError(SOURCE_ID, "ubuntu_usn_index_directory_invalid")
        tree, tree_response = self.http.get_json(SOURCE_ID, TREE_URL.format(sha=tree_sha),
            allowed_hosts=INDEX_HOSTS, max_bytes=MAX_INDEX_BYTES, timeout=45,
            headers={"Accept": "application/vnd.github+json"})
        self.last_response_bytes = len(tree_response.body)
        self.total_response_bytes += self.last_response_bytes
        try:
            parsed_tree_sha, rows = parse_usn_index(directory, tree)
        except ValueError as exc:
            raise FeedError(SOURCE_ID, str(exc)) from None
        if parsed_tree_sha != tree_sha:
            raise FeedError(SOURCE_ID, "ubuntu_usn_index_tree_mismatch")
        return {"tree_sha": tree_sha, "rows": rows}, tree_response.headers.get("ETag"), new_etag
