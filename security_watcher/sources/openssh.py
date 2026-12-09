"""Official OpenSSH security page adapter with explicit-only version claims."""

from __future__ import annotations

from datetime import datetime
from hashlib import sha256
from html.parser import HTMLParser
import re

from ..models import normalize_cve_id
from .http import SafeHTTPClient


HOSTS = frozenset({"www.openssh.org"})
INDEX_URL = "https://www.openssh.org/security.html"
MAX_INDEX_BYTES = 2_000_000
MAX_ENTRIES = 200
CVE = re.compile(r"CVE-[0-9]{4}-[0-9]{4,}", re.I)
VERSION = r"[0-9]+(?:\.[0-9]+){1,2}(?:p[0-9]+)?"
VERSION_RANGE = re.compile(
    rf"(?:(?:Portable\s+)?OpenSSH\s+)?(?:versions?\s+)?({VERSION})\s+(?:to|through)\s+({VERSION})(?:\s+\(inclusive\))?"
    rf"|between\s+(?:versions?\s+)?({VERSION})\s+and\s+({VERSION})(?:\s+\(inclusive\))?", re.I)
VERSION_PRIOR = re.compile(rf"(?:OpenSSH\s+)?(?:versions?\s+)?prior\s+to\s+(?:OpenSSH\s+)?(?:version\s+)?({VERSION})", re.I)
VERSION_PAIR = re.compile(rf"versions?\s+({VERSION})\s+and\s+({VERSION})(?:\s|[,.;])", re.I)
VERSION_ONLY = re.compile(rf"\bonly\s+(?:in\s+)?(?:Portable\s+)?(?:OpenSSH\s+)?(?:version\s+)?({VERSION})\b|(?:OpenSSH\s+)({VERSION})\s+\(only\)", re.I)
CORRECTED = re.compile(rf"(?:bug|bugs)\s+(?:(?:is|are)\s+)?corrected\s+in\s+OpenSSH\s+({VERSION})\b", re.I)
DATE = re.compile(r"\b((?:January|February|March|April|May|June|July|August|September|October|November|December)\s+[0-9]{1,2},\s+[0-9]{4})\b")
NEGATIVE = re.compile(r"\b(?:not vulnerable|newer are not vulnerable|does not allow|does not incorrectly)\b", re.I)
NEGATED_ASSERTION = re.compile(r"\b(?:not|never|does not|do not|did not|was not|were not)\s+(?:believed to be\s+)?(?:vulnerable|affected|allow(?:s|ed)?|permit(?:s|ted)?)\b", re.I)
POSITIVE_ASSERTION = re.compile(r"\b(?:vulnerable|affected|allow(?:s|ed)?|permit(?:s|ted)?|can lead|could allow)\b", re.I)


class _ListItems(HTMLParser):
    def __init__(self):
        super().__init__(convert_charrefs=True)
        self.rows = []
        self.current = None

    def handle_starttag(self, tag, _attrs):
        if tag.lower() == "br" and self.current is not None:
            self.current.append("\n")
        if tag.lower() == "li":
            if self.current is not None:
                self._finish()
            self.current = []

    def handle_data(self, data):
        if self.current is not None:
            self.current.append(data)

    def handle_endtag(self, tag):
        if tag.lower() == "li" and self.current is not None:
            self._finish()

    def close(self):
        super().close()
        if self.current is not None:
            self._finish()

    def _finish(self):
        raw = "".join(self.current)
        text = " ".join(raw.split())
        self.current = None
        if text:
            lines = [" ".join(line.split()) for line in raw.splitlines()]
            lines = [line for line in lines if line]
            self.rows.append({"text": text[:100_000], "lines": lines})


def _scope(text):
    """Return only vendor-stated ranges; never extrapolate from release-note links."""
    found = []
    for match in VERSION_RANGE.finditer(text):
        start, end = match.group(1) or match.group(3), match.group(2) or match.group(4)
        found.append((match.start(), {"introduced": start, "last_affected": end,
            "end_excluding": None, "raw": match.group(0)}))
    for match in VERSION_PRIOR.finditer(text):
        found.append((match.start(), {"introduced": None, "last_affected": None,
            "end_excluding": match.group(1), "raw": match.group(0)}))
    # Explicit finite lists are exact versions, not a continuous range.
    for match in VERSION_PAIR.finditer(text):
        for version in match.groups():
            found.append((match.start(), {"introduced": version, "last_affected": version,
                "end_excluding": None, "raw": match.group(0)}))
    for match in VERSION_ONLY.finditer(text):
        version = match.group(1) or match.group(2)
        found.append((match.start(), {"introduced": version, "last_affected": version,
            "end_excluding": None, "raw": match.group(0)}))
    output = []
    seen = set()
    for _position, item in sorted(found, key=lambda pair: pair[0]):
        key = (item["introduced"], item["last_affected"], item["end_excluding"], item["raw"])
        if key not in seen:
            seen.add(key)
            output.append(item)
    return output


def parse_security_page(html):
    if not isinstance(html, str) or not html or len(html.encode("utf-8")) > MAX_INDEX_BYTES:
        raise ValueError("openssh_index_invalid")
    parser = _ListItems()
    try:
        parser.feed(html)
        parser.close()
    except Exception:
        raise ValueError("openssh_index_html_invalid") from None
    rows = parser.rows
    if not rows or len(rows) > MAX_ENTRIES:
        raise ValueError("openssh_index_entry_count_invalid")
    records = []
    seen = set()
    for row in rows:
        text = row["text"]
        date_match = DATE.search(text)
        cves = sorted({normalize_cve_id(value) for value in CVE.findall(text)})
        if not date_match:
            continue
        try:
            published = datetime.strptime(date_match.group(1), "%B %d, %Y").date().isoformat()
        except ValueError:
            continue
        ranges = _scope(text)
        positive_text = NEGATED_ASSERTION.sub(" ", text)
        if NEGATIVE.search(text) and not POSITIVE_ASSERTION.search(positive_text):
            continue
        if not cves and not ranges:
            continue
        component_match = re.search(r"((?:sshd|ssh-agent|ssh-add|ssh|sftp-server)(?:\([0-9]+\))?)\s+in\s+OpenSSH", text, re.I)
        component = component_match.group(1).lower() if component_match else "openssh"
        lines = row["lines"]
        title = next((line for line in lines if line != date_match.group(1)
                      and not re.search(r"(?:OpenSSH|versions?|prior to version)\b", line, re.I)), "")
        if not title or DATE.search(title):
            title = CVE.sub("", text[date_match.end():]).strip()[:600]
        title = title[:600] or (cves[0] if cves else f"OpenSSH security advisory {published}")
        # OpenSSH's page does not assign an advisory key. A derived key based on
        # date/component/title remains stable when a CVE is added later.
        identity = "\0".join((published, component, title.casefold()))
        external_key = "openssh-" + sha256(identity.encode("utf-8")).hexdigest()[:32]
        if external_key in seen:
            raise ValueError("openssh_advisory_identity_collision")
        seen.add(external_key)
        corrected = sorted(set(CORRECTED.findall(text)))
        records.append({"external_key": external_key, "cve_ids": cves,
            "title": title[:2048], "summary": text[:100_000],
            "published_at": published, "component": component,
            "affected": ranges, "fixed_versions": corrected,
            "raw": {"text": text[:100_000], "component": component, "lines": lines[:100],
                    "affected": ranges, "fixed_versions": corrected}})
    if not records:
        raise ValueError("openssh_index_no_supported_advisories")
    return records


class OpenSSHSecuritySource:
    source_id = "openssh"

    def __init__(self, http=None):
        self.http = http or SafeHTTPClient()
        self.last_response_bytes = 0
        self.etag = None
        self.last_modified = None

    def fetch_advisories(self, *, etag=None, last_modified=None):
        headers = {}
        if isinstance(etag, str) and 0 < len(etag) <= 512:
            headers["If-None-Match"] = etag
        if isinstance(last_modified, str) and 0 < len(last_modified) <= 128:
            headers["If-Modified-Since"] = last_modified
        response = self.http.get(self.source_id, INDEX_URL, allowed_hosts=HOSTS,
            max_bytes=MAX_INDEX_BYTES, timeout=20, headers=headers,
            allow_not_modified=bool(headers))
        self.last_response_bytes = len(response.body)
        self.etag = response.headers.get("ETag") or etag
        self.last_modified = response.headers.get("Last-Modified") or last_modified
        if response.status == 304:
            return None
        try:
            html = response.body.decode("utf-8")
        except UnicodeDecodeError:
            raise ValueError("openssh_index_encoding_invalid") from None
        return parse_security_page(html)
