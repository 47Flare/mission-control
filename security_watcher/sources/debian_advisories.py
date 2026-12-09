"""Structured DSA/DLA indexes published by the Debian Security Tracker team."""

from __future__ import annotations

from datetime import datetime
import re

from ..models import normalize_cve_id
from .http import SafeHTTPClient

HOSTS = frozenset({"salsa.debian.org"})
BASE = "https://salsa.debian.org/security-tracker-team/security-tracker/-/raw/master/data"
KINDS = {"debian-dsa": "DSA", "debian-dla": "DLA"}
HEADER = re.compile(r"^\[(\d{2} [A-Za-z]{3} \d{4})\]\s+(DSA|DLA)-(\d{1,5}-\d{1,2})\s+(\S{1,128})\s+-\s+(.{1,300})$")
CVE_LINE = re.compile(r"^\s*\{([^{}]{1,250000})\}\s*$")
VERSION_LINE = re.compile(r"^\s*\[([a-z0-9][a-z0-9.+-]{0,39})\]\s+-\s+(\S{1,128})\s+(\S{1,256})\s*$", re.I)
PACKAGE = re.compile(r"^[a-z0-9][a-z0-9+.-]{0,127}$", re.I)
VERSION = re.compile(r"^[0-9][A-Za-z0-9.+:~_-]{0,255}$")


def _date(value):
    try:
        return datetime.strptime(value, "%d %b %Y").date().isoformat()
    except ValueError:
        return None


def parse_advisory_list(text, kind, tracked_packages, known_advisories=()):
    """Parse the official three-line advisory records, retaining exact package fixes."""
    if kind not in {"DSA", "DLA"} or not isinstance(text, str) or len(text.encode("utf-8")) > 8_000_000:
        raise ValueError("debian_advisory_list_invalid")
    tracked = {value.casefold() for value in tracked_packages
               if isinstance(value, str) and PACKAGE.fullmatch(value)}
    known = {value for value in known_advisories
             if isinstance(value, str) and 1 <= len(value) <= 512}
    results_by_id = {}
    latest_revision = {}
    current = None

    def finish():
        if current is None:
            return
        if not current["advisory_id"] or current["published_at"] is None:
            raise ValueError("debian_advisory_header_invalid")
        key = current["advisory_id"]
        if current["revision"] < latest_revision.get(key, 0):
            return
        latest_revision[key] = current["revision"]
        # A newer revision may narrow the package scope. A previously matched
        # older revision must then disappear from this source snapshot.
        if current["package"].casefold() in tracked or key in known:
            results_by_id[key] = current
        else:
            results_by_id.pop(key, None)

    headers_seen = 0
    for line in text.splitlines():
        match = HEADER.fullmatch(line)
        if match:
            finish()
            date_text, source_kind, number, package, description = match.groups()
            if source_kind != kind or not PACKAGE.fullmatch(package):
                raise ValueError("debian_advisory_kind_invalid")
            notice_number, revision = number.rsplit("-", 1)
            published = _date(date_text)
            current = {"advisory_id": f"{source_kind}-{notice_number}",
                "revision": int(revision), "source_reference": f"{source_kind}-{number}",
                "title": description.strip()[:2048], "package": package,
                "published_at": published, "cve_ids": (), "fixed": []}
            headers_seen += 1
            if headers_seen > 10_000:
                raise ValueError("debian_advisory_list_too_many_records")
            continue
        if current is None:
            continue
        cve_match = CVE_LINE.fullmatch(line)
        if cve_match:
            cves = set(current["cve_ids"])
            for candidate in re.findall(r"CVE-[0-9]{4}-[0-9]{4,}", cve_match.group(1), re.I):
                try:
                    cves.add(normalize_cve_id(candidate))
                except ValueError:
                    continue
                if len(cves) > 2500:
                    raise ValueError("debian_advisory_cve_list_too_large")
            current["cve_ids"] = tuple(sorted(cves))
            continue
        version_match = VERSION_LINE.fullmatch(line)
        if version_match:
            release, package, version = version_match.groups()
            if package.casefold() == current["package"].casefold() and VERSION.fullmatch(version):
                current["fixed"].append({"release": release.lower(), "package": package,
                                         "fixed": version})
                if len(current["fixed"]) > 256:
                    raise ValueError("debian_advisory_fix_list_too_large")
    finish()
    if headers_seen == 0:
        raise ValueError("debian_advisory_list_empty")
    return list(results_by_id.values())


class DebianAdvisoryListSource:
    def __init__(self, http=None):
        self.http = http or SafeHTTPClient()
        self.last_response_bytes = 0

    def fetch(self, source_id, tracked_packages, *, known_advisories=(), etag=None,
              last_modified=None):
        if source_id not in KINDS:
            raise ValueError("debian_advisory_source_invalid")
        kind = KINDS[source_id]
        headers = {}
        if isinstance(etag, str) and 0 < len(etag) <= 512:
            headers["If-None-Match"] = etag
        if isinstance(last_modified, str) and 0 < len(last_modified) <= 128:
            headers["If-Modified-Since"] = last_modified
        url = f"{BASE}/{kind}/list"
        response = self.http.get(source_id, url, allowed_hosts=HOSTS,
            max_bytes=8_000_000, timeout=60, headers=headers,
            allow_not_modified=bool(headers))
        self.last_response_bytes = len(response.body)
        new_etag = response.headers.get("ETag") or etag
        new_modified = response.headers.get("Last-Modified") or last_modified
        if response.status == 304:
            return None, new_etag, new_modified
        try:
            text = response.body.decode("utf-8")
        except UnicodeDecodeError:
            raise ValueError("debian_advisory_list_encoding_invalid") from None
        return parse_advisory_list(text, kind, tracked_packages, known_advisories), new_etag, new_modified
