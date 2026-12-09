"""OpenSSL's official CVE and vulnerability ledger."""

from __future__ import annotations

from datetime import datetime
from html import unescape
import re

from ..models import normalize_cve_id
from .http import SafeHTTPClient

HOSTS = frozenset({"www.openssl-library.org"})
INDEX_URL = "https://www.openssl-library.org/news/vulnerabilities/"
CVE = re.compile(r"CVE-[0-9]{4}-[0-9]{4,}", re.I)
RANGE = re.compile(r"^from\s+([0-9][A-Za-z0-9.+_-]*)\s+before\s+([0-9][A-Za-z0-9.+_-]*)$", re.I)
SEVERITIES = {"critical", "high", "moderate", "low"}


def _plain(value):
    return " ".join(unescape(re.sub(r"<[^>]*>", " ", value)).split())


def _field(block, label):
    match = re.search(r"<div[^>]*>\s*<span[^>]*>\s*" + re.escape(label)
                      + r"\s*</span>\s*</div>\s*<div[^>]*>(.*?)</div>",
                      block, re.I | re.S)
    return _plain(match.group(1)) if match else None


def _date(value):
    if not value:
        return None
    try:
        return datetime.strptime(value, "%d %B %Y").date().isoformat()
    except ValueError:
        return None


def parse_vulnerabilities(html):
    blocks = re.split(r"(?=<h3\s+id=[\"']CVE-[0-9]{4}-[0-9]{4,}[\"'])", html, flags=re.I)
    records = []
    seen = set()
    for block in blocks:
        heading = re.search(r"<h3\s+id=[\"'](CVE-[0-9]{4}-[0-9]{4,})[\"']", block, re.I)
        if not heading:
            continue
        cve_id = normalize_cve_id(heading.group(1))
        if cve_id in seen:
            continue
        seen.add(cve_id)
        severity_text = _field(block, "Severity")
        severity = severity_text.casefold() if severity_text and severity_text.casefold() in SEVERITIES else None
        published_text = _field(block, "Published at")
        affected_html = re.search(r"<span[^>]*>\s*Affected\s*</span>\s*</div>\s*<div[^>]*>(.*?)</div>",
                                  block, re.I | re.S)
        affected_lines = []
        if affected_html:
            affected_lines = [_plain(value) for value in re.findall(
                r"<li\b[^>]*>(.*?)</li>", affected_html.group(1), re.I | re.S)]
        ranges = []
        for line in affected_lines:
            match = RANGE.fullmatch(line)
            if match:
                start, end = match.groups()
                ranges.append({"introduced": start, "end_excluding": end,
                               "raw": line})
        title = _field(block, "Title") or cve_id
        parts = []
        for paragraph in re.findall(r"<p\b[^>]*>(.*?)</p>", block, re.I | re.S):
            value = _plain(paragraph)
            if value.startswith(("Issue summary:", "Impact summary:", "Description:")):
                parts.append(value)
        summary = "\n\n".join(parts)[:100_000]
        records.append({"external_key": cve_id, "cve_id": cve_id,
            "title": title[:2048], "summary": summary,
            "published_at": _date(published_text), "published_text": published_text,
            "severity": severity, "affected_text": affected_lines,
            "affected": ranges,
            "raw": {"cve_id": cve_id, "vendor_severity": severity,
                    "published_text": published_text, "affected": affected_lines}})
    if not records:
        raise ValueError("openssl_vulnerability_index_empty")
    return records


class OpenSSLVulnerabilitySource:
    source_id = "openssl"

    def __init__(self, http=None):
        self.http = http or SafeHTTPClient()
        self.last_response_bytes = 0
        self.last_modified = None
        self.etag = None

    def fetch_vulnerabilities(self, *, etag=None, last_modified=None):
        headers = {}
        if isinstance(etag, str) and etag and len(etag) <= 512:
            headers["If-None-Match"] = etag
        if isinstance(last_modified, str) and last_modified and len(last_modified) <= 128:
            headers["If-Modified-Since"] = last_modified
        response = self.http.get(self.source_id, INDEX_URL, allowed_hosts=HOSTS,
                                 max_bytes=4_000_000, timeout=30, headers=headers,
                                 allow_not_modified=bool(headers))
        self.last_response_bytes = len(response.body)
        self.last_modified = response.headers.get("Last-Modified") or last_modified
        self.etag = response.headers.get("ETag") or etag
        if response.status == 304:
            return None
        try:
            html = response.body.decode("utf-8")
        except UnicodeDecodeError:
            raise ValueError("openssl_index_encoding_invalid") from None
        return parse_vulnerabilities(html)
