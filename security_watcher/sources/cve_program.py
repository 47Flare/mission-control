"""CVE Program CVE JSON v5 records, fetched by explicit CVE identifier."""

from __future__ import annotations

from ..models import Vulnerability, normalize_cve_id
from .http import SafeHTTPClient


HOSTS = frozenset({"raw.githubusercontent.com"})
BASE = "https://raw.githubusercontent.com/CVEProject/cvelistV5/main/cves"


def record_path(cve_id):
    cve_id = normalize_cve_id(cve_id)
    year, number = cve_id.split("-")[1:]
    bucket = f"{int(number) // 1000}xxx"
    return f"{BASE}/{year}/{bucket}/{cve_id}.json"


def _text(items):
    if not isinstance(items, list):
        return ""
    choices = [item for item in items if isinstance(item, dict)
               and isinstance(item.get("value"), str)]
    english = next((item["value"] for item in choices if item.get("lang") == "en"), None)
    return english or (choices[0]["value"] if choices else "")


class CVEProgramSource:
    source_id = "cve-program"

    def __init__(self, http=None):
        self.http = http or SafeHTTPClient()

    def fetch(self, cve_id):
        cve_id = normalize_cve_id(cve_id)
        value, response = self.http.get_json(
            self.source_id, record_path(cve_id), allowed_hosts=HOSTS,
            max_bytes=900_000, timeout=15)
        metadata = value.get("cveMetadata", {}) if isinstance(value, dict) else {}
        if metadata.get("cveId", "").upper() != cve_id:
            raise ValueError("cve_program_record_id_mismatch")
        containers = value.get("containers", {})
        cna = containers.get("cna", {}) if isinstance(containers, dict) else {}
        descriptions = cna.get("descriptions", [])
        summary = _text(descriptions)
        state = metadata.get("state", "UNKNOWN")
        vulnerability = Vulnerability(
            cve_id=cve_id,
            disclosed_at=metadata.get("datePublished"),
            source_modified_at=metadata.get("dateUpdated"),
            state=state if state in {"PUBLISHED", "REJECTED", "RESERVED"} else "UNKNOWN",
        )
        normalized = {
            "summary": summary,
            "state": vulnerability.state,
            "date_reserved": metadata.get("dateReserved"),
            "affected": cna.get("affected", []),
            "containers_present": sorted(containers.keys()) if isinstance(containers, dict) else [],
        }
        return vulnerability, value, normalized, response.url
