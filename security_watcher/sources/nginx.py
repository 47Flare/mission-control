"""Official nginx security-advisory index parser (vendor-published HTML)."""

from __future__ import annotations

from html.parser import HTMLParser
import re

from ..models import normalize_cve_id
from .http import SafeHTTPClient


HOSTS = frozenset({"nginx.org"})
INDEX_URL = "https://nginx.org/en/security_advisories.html"
CVE = re.compile(r"CVE-[0-9]{4}-[0-9]{4,}", re.IGNORECASE)
VERSION = re.compile(r"^[0-9]+(?:\.[0-9]+){1,2}$")


class _ListItems(HTMLParser):
    def __init__(self):
        super().__init__(convert_charrefs=True)
        self.stack = []
        self.rows = []

    def handle_starttag(self, tag, _attrs):
        if tag == "li":
            self.stack.append([])

    def handle_data(self, data):
        for row in self.stack:
            row.append(data)

    def handle_endtag(self, tag):
        if tag == "li" and self.stack:
            self.rows.append(" ".join(" ".join(self.stack.pop()).split()))


def _versions(value):
    output = []
    for item in value.split(","):
        item = item.strip().rstrip("+.")
        if "-" in item:
            start, end = (part.strip().rstrip("+.") for part in item.split("-", 1))
            if VERSION.fullmatch(start) and VERSION.fullmatch(end):
                branch = (".".join(start.split(".")[:2])
                          if start.split(".")[:2] == end.split(".")[:2] else None)
                output.append({"introduced": start, "last_affected": end,
                               "branch": branch, "fixed": None})
        elif VERSION.fullmatch(item):
            output.append({"introduced": None, "last_affected": None,
                           "branch": ".".join(item.split(".")[:2]), "fixed": item})
    return output


def parse_advisories(html):
    parser = _ListItems()
    parser.feed(html)
    advisories = []
    seen = set()
    for text in parser.rows:
        cve_ids = tuple(sorted({normalize_cve_id(value) for value in CVE.findall(text)}))
        if not cve_ids:
            continue
        before, separator, after = text.partition("Not vulnerable:")
        fixed_text, vulnerable_text = (after.partition("Vulnerable:")[0],
                                       after.partition("Vulnerable:")[2]) if separator else ("", "")
        title_part = before.partition("Advisory")[0].strip()
        if not title_part:
            title_part = before.partition(cve_ids[0])[0].strip()
        title = title_part or f"nginx security advisory {', '.join(cve_ids)}"
        key = "+".join(cve_ids)
        if key in seen:
            continue
        seen.add(key)
        advisories.append({"external_key": key, "cve_ids": cve_ids,
                           "title": title[:2048], "summary": text[:100_000],
                           "fixed": _versions(fixed_text),
                           "affected": _versions(vulnerable_text),
                           "raw": {"text": text[:100_000]}})
    return advisories


class NginxAdvisorySource:
    source_id = "nginx"

    def __init__(self, http=None):
        self.http = http or SafeHTTPClient()
        self.last_response_bytes = 0

    def fetch_advisories(self):
        response = self.http.get(self.source_id, INDEX_URL, allowed_hosts=HOSTS,
                                 max_bytes=4_000_000, timeout=20)
        self.last_response_bytes = len(response.body)
        try:
            html = response.body.decode("utf-8")
        except UnicodeDecodeError:
            raise ValueError("nginx_index_encoding_invalid") from None
        advisories = parse_advisories(html)
        if not advisories:
            raise ValueError("nginx_index_empty")
        return advisories
