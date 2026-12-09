"""Debian Security Tracker structured JSON adapter."""

from __future__ import annotations

from ..models import normalize_cve_id
from .http import SafeHTTPClient


HOSTS = frozenset({"security-tracker.debian.org"})
URL = "https://security-tracker.debian.org/tracker/data/json"


def iter_tracker_records(data):
    """Accept the tracker package-index and CVE-index shapes without guessing fields."""
    if not isinstance(data, dict):
        raise ValueError("debian_tracker_schema_invalid")
    for key, value in data.items():
        if not isinstance(value, dict):
            continue
        if isinstance(key, str) and key.upper().startswith("CVE-"):
            cve_id = normalize_cve_id(key)
            packages = value.get("packages")
            if isinstance(packages, dict):
                for package_name, package_data in packages.items():
                    if isinstance(package_data, dict):
                        yield cve_id, str(package_name), value, package_data
            elif isinstance(value.get("releases"), dict):
                yield cve_id, value.get("package", ""), value, value
            continue
        # Some official exports are indexed by source package, then CVE ID.
        for inner_key, entry in value.items():
            if isinstance(inner_key, str) and inner_key.upper().startswith("CVE-") and isinstance(entry, dict):
                yield normalize_cve_id(inner_key), str(key), entry, entry


class DebianSecurityTrackerSource:
    source_id = "debian"

    def __init__(self, http=None):
        self.http = http or SafeHTTPClient()

    def fetch(self, *, etag=None):
        headers = {"If-None-Match": etag} if etag else None
        data, response = self.http.get_json(
            self.source_id, URL, allowed_hosts=HOSTS,
            max_bytes=80_000_000, timeout=60, headers=headers)
        new_etag = response.headers.get("ETag") if response.headers else None
        return data, new_etag, response.url
