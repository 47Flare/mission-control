"""CVE Program CVE JSON v5 records, fetched by explicit CVE identifier."""

from __future__ import annotations

from ..models import Vulnerability, normalize_cve_id
from .http import SafeHTTPClient


HOSTS = frozenset({"raw.githubusercontent.com"})
BASE = "https://raw.githubusercontent.com/CVEProject/cvelistV5/main/cves"
DELTA_LOG = BASE + "/deltaLog.json"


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


def linux_kernel_cna_details(record):
    """Return a Linux-kernel CNA claim only for explicit Linux-owned records."""
    if not isinstance(record, dict):
        return None
    metadata = record.get("cveMetadata", {})
    containers = record.get("containers", {})
    cna = containers.get("cna", {}) if isinstance(containers, dict) else {}
    provider = cna.get("providerMetadata", {})
    if not isinstance(provider, dict) or str(provider.get("shortName", "")).casefold() != "linux":
        return None
    affected = cna.get("affected", [])
    if not isinstance(affected, list):
        return None
    linux_entries = [item for item in affected if isinstance(item, dict)
                     and str(item.get("vendor", "")).casefold() == "linux"
                     and str(item.get("product", "")).casefold() == "linux"]
    if not linux_entries:
        return None
    cve_id = metadata.get("cveId") if isinstance(metadata, dict) else None
    try:
        cve_id = normalize_cve_id(cve_id)
    except ValueError:
        return None
    descriptions = cna.get("descriptions", [])
    title = cna.get("title")
    if not isinstance(title, str) or not title.strip():
        title = cve_id
    return {"cve_id": cve_id, "title": title[:2048],
            "summary": _text(descriptions)[:100_000],
            # Keep source ranges verbatim. Git commit ranges are not semantic
            # versions and must not be projected into fixed-version fields.
            "affected": linux_entries,
            "published_at": metadata.get("datePublished")}


class CVEProgramSource:
    source_id = "cve-program"

    def __init__(self, http=None):
        self.http = http or SafeHTTPClient()
        self.latest_delta_time = None
        self.last_delta_bytes = 0
        self.last_response_bytes = 0

    def iter_delta_changes(self, *, after_time=None):
        """Stream the official rolling change log, yielding CVE IDs after a watermark."""
        self.latest_delta_time = None
        self.last_delta_bytes = 0
        with self.http.open_json_object(
                self.source_id, DELTA_LOG, allowed_hosts=HOSTS,
                max_bytes=40_000_000, timeout=90) as stream:
            # A change-log batch can contain a large mass-update. The total
            # response cap remains 40 MB; permit one top-level item up to it.
            stream.max_item_bytes = 40_000_000
            for batch in stream.iter_array_values():
                if not isinstance(batch, dict):
                    raise ValueError("cve_program_delta_batch_invalid")
                fetched_at = batch.get("fetchTime")
                if not isinstance(fetched_at, str) or len(fetched_at) > 64:
                    raise ValueError("cve_program_delta_time_invalid")
                if self.latest_delta_time is None or fetched_at > self.latest_delta_time:
                    self.latest_delta_time = fetched_at
                if after_time and fetched_at <= after_time:
                    continue
                for change_type in ("new", "updated", "error"):
                    entries = batch.get(change_type, [])
                    if not isinstance(entries, list):
                        raise ValueError("cve_program_delta_schema_invalid")
                    for entry in entries:
                        if not isinstance(entry, dict):
                            continue
                        try:
                            cve_id = normalize_cve_id(entry.get("cveId", ""))
                        except ValueError:
                            continue
                        changed_at = entry.get("dateUpdated")
                        if not isinstance(changed_at, str) or len(changed_at) > 64:
                            changed_at = fetched_at
                        yield cve_id, changed_at
            self.last_delta_bytes = stream.bytes_received

    def fetch(self, cve_id):
        cve_id = normalize_cve_id(cve_id)
        value, response = self.http.get_json(
            self.source_id, record_path(cve_id), allowed_hosts=HOSTS,
            max_bytes=900_000, timeout=15)
        metadata = value.get("cveMetadata", {}) if isinstance(value, dict) else {}
        if metadata.get("cveId", "").upper() != cve_id:
            raise ValueError("cve_program_record_id_mismatch")
        self.last_response_bytes = len(response.body)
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
            "cna_provider": (cna.get("providerMetadata", {}).get("shortName")
                             if isinstance(cna.get("providerMetadata"), dict) else None),
            "containers_present": sorted(containers.keys()) if isinstance(containers, dict) else [],
        }
        return vulnerability, value, normalized, response.url
