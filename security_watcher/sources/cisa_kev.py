"""CISA Known Exploited Vulnerabilities catalog snapshot."""

from __future__ import annotations

from ..models import normalize_cve_id
from .http import SafeHTTPClient


HOSTS = frozenset({"www.cisa.gov"})
URL = "https://www.cisa.gov/sites/default/files/feeds/known_exploited_vulnerabilities.json"


class CISAKEVSource:
    source_id = "cisa-kev"

    def __init__(self, http=None):
        self.http = http or SafeHTTPClient()

    def fetch(self):
        value, response = self.http.get_json(
            self.source_id, URL, allowed_hosts=HOSTS,
            max_bytes=8_000_000, timeout=20)
        if not isinstance(value, dict) or not isinstance(value.get("vulnerabilities"), list):
            raise ValueError("kev_catalog_schema_invalid")
        entries = []
        for item in value["vulnerabilities"]:
            if not isinstance(item, dict):
                continue
            cve_id = normalize_cve_id(item.get("cveID", ""))
            allowed = ("cveID", "vendorProject", "product", "vulnerabilityName",
                       "dateAdded", "shortDescription", "requiredAction", "dueDate",
                       "knownRansomwareCampaignUse", "notes")
            raw = {key: str(item[key])[:10_000] for key in allowed
                   if isinstance(item.get(key), (str, int, float, bool))}
            entries.append({
                "cve_id": cve_id,
                "date_added": item.get("dateAdded", "")[:64] or None
                if isinstance(item.get("dateAdded", ""), str) else None,
                "due_date": item.get("dueDate", "")[:64] or None
                if isinstance(item.get("dueDate", ""), str) else None,
                "ransomware_use": str(item.get("knownRansomwareCampaignUse", ""))[:32] or None,
                "required_action": str(item.get("requiredAction", ""))[:10_000],
                "raw": raw,
            })
        return {"catalog_version": value.get("catalogVersion"),
                "date_released": value.get("dateReleased"),
                "entries": entries, "url": response.url}
