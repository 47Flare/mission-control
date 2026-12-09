"""Debian Security Tracker structured JSON adapter."""

from __future__ import annotations

from email.utils import parsedate_to_datetime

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

    def iter_tracked_package_records(self, package_names, *, last_modified=None):
        return _TrackedPackageRecords(self, package_names, last_modified)


class _TrackedPackageRecords:
    def __init__(self, source, package_names, last_modified):
        self.source = source
        self.package_names = {str(value).strip().casefold() for value in package_names
                              if isinstance(value, str) and value.strip()}
        self.last_modified = None
        self.bytes_received = 0
        self.top_level_items = 0
        self.matched_packages = 0
        self.matched_package_names = set()
        try:
            parsed = parsedate_to_datetime(last_modified) if last_modified else None
            self.last_modified_cursor = parsed.strftime("%a, %d %b %Y %H:%M:%S GMT") if parsed else None
        except (TypeError, ValueError, OverflowError):
            self.last_modified_cursor = None

    def __iter__(self):
        headers = ({"If-Modified-Since": self.last_modified_cursor}
                   if self.last_modified_cursor else None)
        stream = None
        try:
            with self.source.http.open_json_object(
                    self.source.source_id, URL, allowed_hosts=HOSTS,
                    max_bytes=120_000_000, timeout=120, headers=headers) as stream:
                modified = stream.headers.get("Last-Modified") if stream.headers else None
                try:
                    parsed = parsedate_to_datetime(modified) if modified else None
                    self.last_modified = parsed.strftime("%a, %d %b %Y %H:%M:%S GMT") if parsed else None
                except (TypeError, ValueError, OverflowError):
                    self.last_modified = None
                for package, cve_id, record in stream.iter_package_items(self.package_names):
                    if not isinstance(record, dict):
                        raise ValueError("debian_tracker_record_invalid")
                    try:
                        cve_id = normalize_cve_id(cve_id)
                    except ValueError:
                        continue
                    self.matched_package_names.add(package.casefold())
                    yield cve_id, package, record, record
        finally:
            if stream is not None:
                self.bytes_received = stream.bytes_received
                self.top_level_items = stream.top_level_items
                self.matched_packages = len(stream.matched_packages)
        if self.top_level_items == 0:
            raise ValueError("debian_tracker_schema_invalid")
