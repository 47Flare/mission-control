"""NVD CVE API 2.0 incremental adapter with bounded pagination."""

from __future__ import annotations

from datetime import datetime
from urllib.parse import urlencode

from ..models import Vulnerability, normalize_cve_id
from .http import SafeHTTPClient


HOSTS = frozenset({"services.nvd.nist.gov"})
BASE = "https://services.nvd.nist.gov/rest/json/cves/2.0"


def _description(items):
    if not isinstance(items, list):
        return ""
    for item in items:
        if isinstance(item, dict) and item.get("lang") == "en" and isinstance(item.get("value"), str):
            return item["value"][:100_000]
    return ""


def _cpe_matches(configurations, *, limit=500):
    output = []
    truncated = False
    stack = list(configurations) if isinstance(configurations, list) else []
    visited = 0
    while stack and visited < 20_000:
        current = stack.pop()
        visited += 1
        if isinstance(current, list):
            stack.extend(current[:20_000 - visited])
        elif isinstance(current, dict):
            values = current.get("cpeMatch", [])
            if isinstance(values, list):
                for item in values:
                    if not isinstance(item, dict):
                        continue
                    if len(output) >= limit:
                        truncated = True
                        break
                    bounded = {}
                    for key in ("criteria", "matchCriteriaId", "versionStartIncluding",
                                "versionStartExcluding", "versionEndIncluding", "versionEndExcluding"):
                        if isinstance(item.get(key), str):
                            bounded[key] = item[key][:255 if key in {"criteria", "matchCriteriaId"} else 128]
                    if type(item.get("vulnerable")) is bool:
                        bounded["vulnerable"] = item["vulnerable"]
                    output.append(bounded)
            for key in ("nodes", "children"):
                values = current.get(key)
                if isinstance(values, list):
                    stack.extend(values[:20_000 - visited])
    return output, truncated or bool(stack)


def parse_nvd_record(wrapper):
    cve = wrapper.get("cve", {}) if isinstance(wrapper, dict) else {}
    cve_id = normalize_cve_id(cve.get("id", ""))
    status = cve.get("vulnStatus", "UNKNOWN").upper()
    state = "REJECTED" if status in {"REJECT", "REJECTED"} else "PUBLISHED"
    vuln = Vulnerability(cve_id, cve.get("published"), cve.get("lastModified"), state)
    metrics = cve.get("metrics", {})
    cvss = []
    for metric_key in ("cvssMetricV40", "cvssMetricV31", "cvssMetricV30", "cvssMetricV2"):
        for entry in metrics.get(metric_key, []) if isinstance(metrics, dict) else ():
            data = entry.get("cvssData", {}) if isinstance(entry, dict) else {}
            if not isinstance(data, dict):
                continue
            score = data.get("baseScore")
            if score is not None and (isinstance(score, bool) or not isinstance(score, (int, float))):
                continue
            cvss.append({"source": str(entry.get("source", ""))[:255], "type": str(entry.get("type", ""))[:40],
                         "version": str(data.get("version", ""))[:20], "score": score,
                         "severity": str(data.get("baseSeverity", ""))[:40],
                         "vector": str(data.get("vectorString", ""))[:512]})
            if len(cvss) >= 20:
                break
        if len(cvss) >= 20:
            break
    weaknesses = []
    for weakness in cve.get("weaknesses", [])[:20] if isinstance(cve.get("weaknesses"), list) else []:
        if isinstance(weakness, dict):
            weaknesses.append({"source": str(weakness.get("source", ""))[:255],
                               "type": str(weakness.get("type", ""))[:40],
                               "description": [{"lang": str(item.get("lang", ""))[:20],
                                                "value": str(item.get("value", ""))[:1000]}
                                               for item in weakness.get("description", [])[:10]
                                               if isinstance(item, dict)]
                               if isinstance(weakness.get("description"), list) else []})
    cpe_matches, cpe_truncated = _cpe_matches(cve.get("configurations", []))
    normalized = {"summary": _description(cve.get("descriptions")),
                  "weaknesses": weaknesses,
                  "cvss": cvss, "cpe_matches": cpe_matches,
                  "cpe_matches_truncated": cpe_truncated}
    return vuln, normalized


class NVDSource:
    source_id = "nvd"

    def __init__(self, http=None, *, page_size=2000, max_records=10000):
        self.http = http or SafeHTTPClient()
        self.page_size = min(2000, max(1, int(page_size)))
        self.max_records = max(1, int(max_records))
        self.last_response_bytes = 0

    def fetch_modified(self, start: datetime, end: datetime, *, api_key=None):
        if start.tzinfo is None or end.tzinfo is None or start >= end:
            raise ValueError("nvd_window_invalid")
        if (end - start).total_seconds() > 120 * 24 * 3600:
            raise ValueError("nvd_window_exceeds_api_limit")
        start_index, seen = 0, 0
        while True:
            records, total = self.fetch_modified_page(start, end, start_index=start_index,
                                                       api_key=api_key)
            for record in records:
                yield record
                seen += 1
                if seen >= self.max_records:
                    return
            start_index += len(records)
            if not records or start_index >= total:
                return

    def fetch_modified_page(self, start: datetime, end: datetime, *, start_index=0,
                            api_key=None):
        return self._fetch_date_page("lastMod", start, end,
                                     start_index=start_index, api_key=api_key)

    def fetch_published_page(self, start: datetime, end: datetime, *, start_index=0,
                             api_key=None):
        return self._fetch_date_page("pub", start, end,
                                     start_index=start_index, api_key=api_key)

    def _fetch_date_page(self, date_field, start, end, *, start_index=0, api_key=None):
        if start.tzinfo is None or end.tzinfo is None or start >= end:
            raise ValueError("nvd_window_invalid")
        if (end - start).total_seconds() > 120 * 24 * 3600:
            raise ValueError("nvd_window_exceeds_api_limit")
        if type(start_index) is not int or start_index < 0:
            raise ValueError("nvd_pagination_invalid")
        start_text = start.isoformat(timespec="milliseconds").replace("+00:00", "Z")
        end_text = end.isoformat(timespec="milliseconds").replace("+00:00", "Z")
        params = {f"{date_field}StartDate": start_text, f"{date_field}EndDate": end_text,
                  "resultsPerPage": str(self.page_size), "startIndex": str(start_index)}
        headers = {"apiKey": api_key} if api_key else None
        payload, response = self.http.get_json(
            self.source_id, BASE + "?" + urlencode(params), allowed_hosts=HOSTS,
            max_bytes=12_000_000, timeout=30, headers=headers)
        self.last_response_bytes = len(response.body)
        records = payload.get("vulnerabilities", []) if isinstance(payload, dict) else None
        total = payload.get("totalResults") if isinstance(payload, dict) else None
        if not isinstance(records, list) or type(total) is not int:
            raise ValueError("nvd_schema_invalid")
        return [parse_nvd_record(record) for record in records], total
