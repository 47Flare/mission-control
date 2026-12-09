"""Apache HTTP Server's official 2.4 vulnerability ledger."""

from __future__ import annotations

from html import unescape
from html.parser import HTMLParser
import re

from ..models import normalize_cve_id
from .http import SafeHTTPClient

HOSTS = frozenset({"httpd.apache.org"})
INDEX_URL = "https://httpd.apache.org/security/vulnerabilities_24.html"
CVE = re.compile(r"CVE-[0-9]{4}-[0-9]{4,}", re.IGNORECASE)
VERSION = r"[0-9]+\.[0-9]+(?:\.[0-9]+)?"


class _VulnerabilitySections(HTMLParser):
    def __init__(self):
        super().__init__(convert_charrefs=True)
        self.tag_stack = []
        self.sections = []
        self.current = None
        self.release = None

    def handle_starttag(self, tag, attrs):
        attrs = dict(attrs)
        self.tag_stack.append(tag)
        if tag == "h1":
            self.current = {"kind": "release", "text": []}
        elif tag == "h3":
            self.current = {"kind": "cve", "text": []}

    def handle_data(self, data):
        if self.current is not None:
            self.current["text"].append(data)

    def handle_endtag(self, tag):
        if tag == "h1" and self.current and self.current["kind"] == "release":
            value = " ".join(" ".join(self.current["text"]).split())
            match = re.search(r"Fixed in Apache HTTP Server (" + VERSION + r")", value)
            if match:
                self.release = match.group(1)
            self.current = None
        elif tag == "h3" and self.current and self.current["kind"] == "cve":
            value = " ".join(" ".join(self.current["text"]).split())
            ids = sorted({normalize_cve_id(item) for item in CVE.findall(value)})
            if ids:
                self.sections.append({"heading": value, "release": self.release,
                                      "cve_ids": tuple(ids)})
            self.current = None
        if self.tag_stack:
            self.tag_stack.pop()


def _range_claim(text):
    # The source has a structured "Affects |" row; only parse its explicit range.
    match = re.search(r"\bAffects\s*\|\s*(?:from\s+)?(" + VERSION + r")\s+(?:through|to)\s+(" + VERSION + r")", text, re.I)
    if not match:
        return []
    start, end = match.groups()
    return [{"introduced": start, "last_affected": end,
             "branch": ".".join(end.split(".")[:2]), "fixed": None}]


def parse_advisories(html):
    parser = _VulnerabilitySections()
    parser.feed(html)
    # Split the document on the source's stable CVE heading ids, then pair each
    # resulting block with the heading metadata captured above.
    blocks = re.split(r"(?=<h3\b)", html, flags=re.I)
    advisories = []
    for section, block in zip(parser.sections, (part for part in blocks if re.search(r"<h3\b", part, re.I))):
        separated = re.sub(r"</t[dh]\s*>\s*<t[dh][^>]*>", " | ", block, flags=re.I)
        plain = " ".join(unescape(re.sub(r"<[^>]*>", " ", separated)).split()).replace("\u00b6", "").strip()
        title = section["heading"]
        cve_ids = section["cve_ids"]
        severity_match = re.search(r"\((critical|important|moderate|low)\)", title, re.I)
        severity = severity_match.group(1).lower() if severity_match else None
        release = section["release"]
        external_key = "+".join(cve_ids)
        fixed = []
        if release:
            fixed.append({"introduced": None, "last_affected": None,
                          "branch": ".".join(release.split(".")[:2]), "fixed": release})
        advisories.append({"external_key": external_key, "cve_ids": cve_ids,
                           "title": title[:2048], "summary": plain[:100_000],
                           "severity": severity,
                           "published_at": None,
                           "fixed": fixed, "affected": _range_claim(plain),
                           "raw": {"text": plain[:100_000], "vendor_severity": severity}})
    return advisories


class ApacheHTTPDAdvisorySource:
    source_id = "apache-httpd"

    def __init__(self, http=None):
        self.http = http or SafeHTTPClient()
        self.last_response_bytes = 0

    def fetch_advisories(self):
        response = self.http.get(self.source_id, INDEX_URL, allowed_hosts=HOSTS,
                                 max_bytes=8_000_000, timeout=25)
        self.last_response_bytes = len(response.body)
        try:
            html = response.body.decode("utf-8")
        except UnicodeDecodeError:
            raise ValueError("apache_httpd_index_encoding_invalid") from None
        advisories = parse_advisories(html)
        if not advisories:
            raise ValueError("apache_httpd_index_empty")
        return advisories
