"""Canonical-published Ubuntu OSV adapter via the central OSV query API."""

from __future__ import annotations

import re
from urllib.parse import quote
from ..models import normalize_cve_id
from .http import SafeHTTPClient


HOSTS = frozenset({"api.osv.dev"})
URL = "https://api.osv.dev/v1/querybatch"
VULN_URL = "https://api.osv.dev/v1/vulns/"


def cve_ids_from_osv(record):
    upstream = record.get("upstream", [])
    aliases = record.get("aliases", [])
    values = (upstream if isinstance(upstream, list) else []) + (aliases if isinstance(aliases, list) else [])
    record_id = record.get("id", "")
    if isinstance(record_id, str) and record_id.upper().startswith("UBUNTU-CVE-"):
        values.append(record_id[len("UBUNTU-"):])
    output = set()
    for value in values:
        try:
            output.add(normalize_cve_id(value))
        except ValueError:
            continue
    return tuple(sorted(output))


def _queries(package_names, releases):
    result = []
    for release in releases:
        release = release.strip()
        if not re.fullmatch(r"(?:Pro:)?\d{2}\.\d{2}(?::LTS)?", release):
            raise ValueError("ubuntu_release_invalid")
        for name in sorted(set(package_names)):
            if not name or len(name) > 255:
                continue
            result.append({"package": {"ecosystem": f"Ubuntu:{release}", "name": name}})
    return result


class UbuntuOSVSource:
    source_id = "ubuntu"

    def __init__(self, http=None):
        self.http = http or SafeHTTPClient()

    def build_queries(self, package_names, releases):
        return _queries(package_names, releases)

    def query_batch(self, queries):
        if not isinstance(queries, list) or len(queries) > 100:
            raise ValueError("ubuntu_osv_batch_invalid")
        value, _response = self.http.post_json(
            self.source_id, URL, {"queries": queries}, allowed_hosts=HOSTS,
            max_bytes=8_000_000, timeout=30)
        results = value.get("results") if isinstance(value, dict) else None
        if not isinstance(results, list) or len(results) != len(queries):
            raise ValueError("ubuntu_osv_schema_invalid")
        output = []
        for result in results:
            if not isinstance(result, dict) or not isinstance(result.get("vulns", []), list):
                raise ValueError("ubuntu_osv_schema_invalid")
            references = []
            for item in result.get("vulns", []):
                if isinstance(item, dict) and isinstance(item.get("id"), str) and len(item["id"]) <= 255:
                    references.append({"id": item["id"], "modified": item.get("modified")})
            token = result.get("next_page_token")
            if token is not None and (not isinstance(token, str) or len(token) > 2048):
                raise ValueError("ubuntu_osv_pagination_invalid")
            output.append({"vulns": references, "next_page_token": token})
        return output

    def fetch_vulnerability(self, vulnerability_id):
        if not isinstance(vulnerability_id, str) or not vulnerability_id or len(vulnerability_id) > 255:
            raise ValueError("ubuntu_osv_id_invalid")
        value, _response = self.http.get_json(
            self.source_id, VULN_URL + quote(vulnerability_id, safe=""),
            allowed_hosts=HOSTS, max_bytes=500_000, timeout=15)
        if not isinstance(value, dict) or value.get("id") != vulnerability_id:
            raise ValueError("ubuntu_osv_record_id_mismatch")
        return value
