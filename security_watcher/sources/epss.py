"""FIRST EPSS batch lookups for CVEs already present in the local catalog."""

from __future__ import annotations

from urllib.parse import urlencode

from ..models import normalize_cve_id
from .http import SafeHTTPClient


HOSTS = frozenset({"api.first.org"})
BASE = "https://api.first.org/data/v1/epss"


class FIRSTEPSSSource:
    source_id = "first-epss"

    def __init__(self, http=None):
        self.http = http or SafeHTTPClient()

    def fetch_batch(self, cve_ids):
        valid = sorted({normalize_cve_id(value) for value in cve_ids})
        if not valid:
            return []
        # FIRST documents a 2,000-character limit on this parameter.
        if len(",".join(valid)) > 1900:
            raise ValueError("epss_batch_too_large")
        url = BASE + "?" + urlencode({"cve": ",".join(valid)})
        value, _response = self.http.get_json(
            self.source_id, url, allowed_hosts=HOSTS,
            max_bytes=2_000_000, timeout=15)
        if not isinstance(value, dict) or not isinstance(value.get("data"), list):
            raise ValueError("epss_schema_invalid")
        output = []
        for row in value["data"]:
            if not isinstance(row, dict):
                continue
            cve_id = normalize_cve_id(row.get("cve", ""))
            score = float(row["epss"])
            percentile = float(row["percentile"])
            if not 0 <= score <= 1 or not 0 <= percentile <= 1:
                raise ValueError("epss_value_invalid")
            output.append({"cve_id": cve_id, "score": score,
                           "percentile": percentile,
                           "score_date": row.get("date") or row.get("created"),
                           "raw": row})
        return output
