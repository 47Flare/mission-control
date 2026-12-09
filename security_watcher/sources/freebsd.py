"""Official FreeBSD base-system security advisories (signed .asc messages)."""

from __future__ import annotations

from html.parser import HTMLParser
import re
from urllib.parse import unquote, urljoin, urlsplit

from ..models import normalize_cve_id
from .http import SafeHTTPClient


HOSTS = frozenset({"www.freebsd.org"})
INDEX_URL = "https://www.freebsd.org/security/advisories/"
SA_ID = re.compile(r"FreeBSD-SA-[0-9]{2}:[0-9]{2,3}\.[a-z0-9_-]+", re.IGNORECASE)
CVE = re.compile(r"CVE-[0-9]{4}-[0-9]{4,}", re.IGNORECASE)
CORRECTED = re.compile(r"^\s*(\d{4}-\d{2}-\d{2})(?:\s+[^()]*)?\(([^,()]{1,80}),\s*([^()]{1,100})\)\s*$")


class _AdvisoryIndexParser(HTMLParser):
    def __init__(self):
        super().__init__(convert_charrefs=True)
        self.rows = []
        self._row = None
        self._anchor = None

    def handle_starttag(self, tag, attrs):
        attrs = dict(attrs)
        if tag == "tr":
            self._row = {"text": [], "links": []}
        elif tag == "a" and self._row is not None:
            self._anchor = {"href": attrs.get("href", ""), "text": []}

    def handle_data(self, data):
        if self._row is not None:
            self._row["text"].append(data)
        if self._anchor is not None:
            self._anchor["text"].append(data)

    def handle_endtag(self, tag):
        if tag == "a" and self._anchor is not None and self._row is not None:
            self._row["links"].append(self._anchor)
            self._anchor = None
        elif tag == "tr" and self._row is not None:
            self.rows.append(self._row)
            self._row = None


def parse_advisory_index(html):
    parser = _AdvisoryIndexParser()
    parser.feed(html)
    output = []
    seen = set()
    for row in parser.rows:
        row_text = " ".join(" ".join(row["text"]).split())
        date = re.search(r"\b(20\d{2}-\d{2}-\d{2})\b", row_text)
        for anchor in row["links"]:
            href = unquote(anchor["href"])
            name = " ".join(anchor["text"]).strip()
            match = SA_ID.search(name) or SA_ID.search(href)
            if not match or not href.lower().endswith(".asc"):
                continue
            advisory_id = match.group(0).upper()
            if advisory_id in seen:
                continue
            seen.add(advisory_id)
            url = urljoin(INDEX_URL, href)
            if urlsplit(url).hostname not in HOSTS or not url.endswith(".asc"):
                continue
            output.append({"advisory_id": advisory_id, "date": date.group(1) if date else None,
                           "url": url})
    return output


def parse_signed_advisory(body, advisory_id):
    """Parse the signed cleartext portion; signature is retained, not claimed verified."""
    if not isinstance(body, str) or len(body) > 500_000:
        raise ValueError("freebsd_advisory_invalid")
    begin = body.find("-----BEGIN PGP SIGNED MESSAGE-----")
    signature = body.find("-----BEGIN PGP SIGNATURE-----")
    if begin < 0 or signature <= begin:
        raise ValueError("freebsd_advisory_signature_envelope_invalid")
    signed = body[begin:signature]
    lines = signed.splitlines()
    separator = next((index for index, line in enumerate(lines) if not line.strip()), None)
    if separator is None:
        raise ValueError("freebsd_advisory_header_invalid")
    cleartext = "\n".join(line[2:] if line.startswith("- ") else line
                           for line in lines[separator + 1:]).strip()
    fields = {}
    current = None
    for line in cleartext.splitlines():
        if not line.strip():
            continue
        match = re.match(r"^([A-Za-z][A-Za-z ]{0,30}):\s*(.*)$", line)
        if match:
            current = match.group(1).strip().casefold()
            fields.setdefault(current, []).append(match.group(2).strip())
        elif current:
            fields[current].append(line.strip())
    topic = " ".join(fields.get("topic", [])).strip() or advisory_id
    announced = next(iter(fields.get("announced", [])), None)
    cve_ids = tuple(sorted({normalize_cve_id(value) for value in CVE.findall(cleartext)}))
    corrected = []
    for line in fields.get("corrected", []):
        match = CORRECTED.match(line)
        if match:
            corrected.append({"corrected_at": match.group(1), "branch": match.group(2).strip(),
                              "fixed_version": match.group(3).strip()})
    return {"advisory_id": advisory_id, "title": topic[:2048],
            "summary": cleartext[:100_000], "announced": announced,
            "cve_ids": cve_ids, "corrected": corrected,
            "affected": " ".join(fields.get("affects", []))[:4000],
            "raw": {"signed_message": body, "signature_present": True,
                    "signature_verified": False}}


class FreeBSDSecurityAdvisorySource:
    source_id = "freebsd"

    def __init__(self, http=None):
        self.http = http or SafeHTTPClient()
        self.last_index_bytes = 0
        self.last_advisory_bytes = 0
        self.last_sync_bytes = 0

    def fetch_index(self):
        response = self.http.get(self.source_id, INDEX_URL, allowed_hosts=HOSTS,
                                 max_bytes=4_000_000, timeout=20)
        self.last_index_bytes = len(response.body)
        self.last_sync_bytes = self.last_index_bytes
        try:
            html = response.body.decode("utf-8")
        except UnicodeDecodeError:
            raise ValueError("freebsd_index_encoding_invalid") from None
        entries = parse_advisory_index(html)
        if not entries:
            raise ValueError("freebsd_index_empty")
        return entries

    def fetch_advisory(self, entry):
        url = entry.get("url")
        if not isinstance(url, str) or urlsplit(url).hostname not in HOSTS or not url.endswith(".asc"):
            raise ValueError("freebsd_advisory_url_invalid")
        response = self.http.get(self.source_id, url, allowed_hosts=HOSTS,
                                 max_bytes=600_000, timeout=20)
        self.last_advisory_bytes = len(response.body)
        self.last_sync_bytes += self.last_advisory_bytes
        try:
            text = response.body.decode("utf-8")
        except UnicodeDecodeError:
            raise ValueError("freebsd_advisory_encoding_invalid") from None
        parsed = parse_signed_advisory(text, entry["advisory_id"])
        parsed["source_published_at"] = entry.get("date") or parsed.get("announced")
        parsed["url"] = response.url
        return parsed
