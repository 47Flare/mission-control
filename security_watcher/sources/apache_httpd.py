"""Apache HTTP Server's official 2.4 vulnerability ledger."""

from __future__ import annotations

from datetime import date
from hashlib import sha256
from html import unescape
from html.parser import HTMLParser
import json
import re

from ..models import normalize_cve_id
from .http import SafeHTTPClient

HOSTS = frozenset({"httpd.apache.org"})
INDEX_URL = "https://httpd.apache.org/security/vulnerabilities-httpd.json"
CVE = re.compile(r"CVE-[0-9]{4}-[0-9]{4,}", re.IGNORECASE)
VERSION = r"[0-9]+\.[0-9]+(?:\.[0-9]+)?"
VERSION_RE = re.compile(rf"^{VERSION}$")
MAX_INDEX_BYTES = 5_000_000
MAX_RECORDS = 1000
SEVERITIES = {"critical", "important", "moderate", "low"}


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


def _version_branch(value):
    if isinstance(value, str) and VERSION_RE.fullmatch(value):
        return ".".join(value.split(".")[:2])
    return None


def _english_text(items, *, limit=100_000):
    if not isinstance(items, list):
        return ""
    for item in items[:50]:
        if isinstance(item, dict) and item.get("lang") in {"en", "eng"}:
            value = item.get("value")
            if isinstance(value, str):
                return value[:limit]
    return ""


def _release_versions(timeline):
    found = []
    for item in timeline if isinstance(timeline, list) else ():
        value = item.get("value") if isinstance(item, dict) else None
        if isinstance(value, str):
            match = re.search(rf"\b({VERSION})\s+released\b", value, re.I)
            if match:
                found.append(match.group(1))
    return sorted(set(found))


def _fixed_for_affected(releases, affected):
    def parts(value):
        return tuple(int(part) for part in value.split(".")) + (0,) * (3 - len(value.split(".")))

    fixed = []
    for version in releases:
        branch = _version_branch(version)
        if not branch:
            continue
        candidate = parts(version)
        for claim in affected:
            if claim.get("branch") != branch:
                continue
            raw_claim = claim.get("raw")
            if (isinstance(raw_claim, dict) and "version" in raw_claim
                    and raw_claim.get("lessThan") is None
                    and raw_claim.get("lessThanOrEqual") is None):
                # CVE 5's single-version form is an exact point, not a range;
                # a later same-branch release alone does not prove a fix.
                continue
            exclusive = claim.get("end_excluding")
            boundary = claim.get("last_affected") or exclusive
            if boundary is None:
                boundary = claim.get("introduced") or claim.get("start_excluding")
            beyond = (candidate >= parts(exclusive) if exclusive else
                      boundary is None or candidate > parts(boundary))
            if beyond:
                fixed.append({"branch": branch, "fixed": version})
                break
    return sorted({(item["branch"], item["fixed"]): item for item in fixed}.values(),
                  key=lambda item: (item["branch"], item["fixed"]))


def _apache_record_legacy(record, cve_id):
    metadata = record.get("CVE_data_meta", {})
    title = metadata.get("TITLE") if isinstance(metadata, dict) else None
    description = record.get("description", {})
    summary = _english_text(description.get("description_data") if isinstance(description, dict) else None)
    published = metadata.get("DATE_PUBLIC") if isinstance(metadata, dict) else None
    if published is not None:
        try:
            published = date.fromisoformat(published).isoformat()
        except (TypeError, ValueError):
            published = None
    impacts = record.get("impact", [])
    severity = None
    for impact in impacts if isinstance(impacts, list) else ():
        if not isinstance(impact, dict):
            continue
        value = next((v for v in impact.values() if isinstance(v, str)), "").casefold()
        if value in SEVERITIES:
            severity = value
            break
    affected = []
    product_match = False
    vendor = record.get("affects", {}).get("vendor", {})
    for vendor_row in vendor.get("vendor_data", []) if isinstance(vendor, dict) else ():
        if vendor_row.get("vendor_name") != "Apache Software Foundation":
            continue
        for product in vendor_row.get("product", {}).get("product_data", []):
            if product.get("product_name") != "Apache HTTP Server":
                continue
            product_match = True
            versions = product.get("version", {}).get("version_data", [])
            if not isinstance(versions, list) or len(versions) > 10_000:
                raise ValueError("apache_httpd_versions_invalid")
            for item in versions:
                if not isinstance(item, dict):
                    continue
                version = item.get("version_value")
                branch = item.get("version_name")
                operator = item.get("version_affected")
                if not isinstance(version, str) or not VERSION_RE.fullmatch(version):
                    continue
                if operator == "=":
                    affected.append({"introduced": version, "last_affected": version,
                        "start_excluding": None, "end_excluding": None,
                        "branch": branch if isinstance(branch, str) and re.fullmatch(r"[0-9]+\.[0-9]+", branch) else _version_branch(version),
                        "raw": {"version_affected": operator, "version_value": version,
                                "version_name": branch}})
                elif operator == "<=":
                    affected.append({"introduced": None, "last_affected": version,
                        "start_excluding": None, "end_excluding": None,
                        "branch": branch if isinstance(branch, str) and re.fullmatch(r"[0-9]+\.[0-9]+", branch) else _version_branch(version),
                        "raw": {"version_affected": operator, "version_value": version,
                                "version_name": branch}})
                elif operator == "<":
                    affected.append({"introduced": None, "last_affected": None,
                        "start_excluding": None, "end_excluding": version,
                        "branch": branch if isinstance(branch, str) and re.fullmatch(r"[0-9]+\.[0-9]+", branch) else _version_branch(version),
                        "raw": {"version_affected": operator, "version_value": version,
                                "version_name": branch}})
                elif operator == ">=":
                    affected.append({"introduced": version, "last_affected": None,
                        "start_excluding": None, "end_excluding": None,
                        "branch": branch if isinstance(branch, str) and re.fullmatch(r"[0-9]+\.[0-9]+", branch) else _version_branch(version),
                        "raw": {"version_affected": operator, "version_value": version,
                                "version_name": branch}})
                elif operator == ">":
                    affected.append({"introduced": None, "last_affected": None,
                        "start_excluding": version, "end_excluding": None,
                        "branch": branch if isinstance(branch, str) and re.fullmatch(r"[0-9]+\.[0-9]+", branch) else _version_branch(version),
                        "raw": {"version_affected": operator, "version_value": version,
                                "version_name": branch}})
                # The upstream operators ?= and !< are retained in raw source but
                # not projected: their exact version semantics are undocumented.
    timeline = record.get("timeline", [])
    releases = _release_versions(timeline)
    fixed = _fixed_for_affected(releases, affected)
    return {"external_key": cve_id, "cve_ids": (cve_id,),
        "title": (title if isinstance(title, str) and title.strip() else cve_id)[:2048],
        "summary": summary, "severity": severity, "published_at": published,
        "source_modified_at": None, "product_match": product_match,
        "affected": affected, "fixed": fixed,
        "raw": record, "source_status": "active"}


def _apache_record_v5(record, cve_id):
    cna = record.get("containers", {}).get("cna", {})
    affected = []
    product_match = False
    entries = cna.get("affected", [])
    if not isinstance(entries, list) or len(entries) > 100:
        raise ValueError("apache_httpd_v5_affected_invalid")
    for product in entries:
        if (not isinstance(product, dict)
                or product.get("vendor") != "Apache Software Foundation"
                or product.get("product") != "Apache HTTP Server"):
            continue
        product_match = True
        versions = product.get("versions", [])
        if not isinstance(versions, list) or len(versions) > 10_000:
            raise ValueError("apache_httpd_v5_versions_invalid")
        for item in versions:
            if not isinstance(item, dict) or item.get("status") != "affected":
                continue
            start = item.get("version")
            less_than = item.get("lessThan")
            less_than_equal = item.get("lessThanOrEqual")
            if not isinstance(start, str) or not VERSION_RE.fullmatch(start):
                continue
            has_bound = less_than is not None or less_than_equal is not None
            if has_bound and item.get("versionType") != "semver":
                continue
            if not has_bound and item.get("versionType") not in {None, "semver"}:
                continue
            if (less_than is not None and less_than_equal is not None):
                continue
            if less_than is not None and (not isinstance(less_than, str) or not VERSION_RE.fullmatch(less_than)):
                continue
            if less_than_equal is not None and (not isinstance(less_than_equal, str) or not VERSION_RE.fullmatch(less_than_equal)):
                continue
            branch = _version_branch(start)
            affected.append({"introduced": start,
                "last_affected": less_than_equal if has_bound else start,
                "start_excluding": None, "end_excluding": less_than,
                "branch": branch, "raw": item})
    metrics = cna.get("metrics", [])
    severity = None
    for metric in metrics if isinstance(metrics, list) else ():
        if not isinstance(metric, dict):
            continue
        other = metric.get("other", {})
        content = other.get("content", {}) if isinstance(other, dict) else {}
        value = content.get("text") if isinstance(content, dict) else None
        cvss = next((metric[key] for key in ("cvssV4_0", "cvssV3_1", "cvssV3_0", "cvssV2_0")
                     if isinstance(metric.get(key), dict)), None)
        if not isinstance(value, str) and isinstance(cvss, dict):
            value = cvss.get("baseSeverity")
        if isinstance(value, str) and value.casefold() in SEVERITIES:
            severity = value.casefold()
            break
    timeline = cna.get("timeline", [])
    releases = _release_versions(timeline)
    fixed = _fixed_for_affected(releases, affected)
    published = record.get("cveMetadata", {}).get("datePublished")
    modified = record.get("cveMetadata", {}).get("dateUpdated")
    for name in ("published", "modified"):
        value = published if name == "published" else modified
        if value is not None:
            try:
                parsed = date.fromisoformat(value[:10])
                if name == "published": published = parsed.isoformat()
                else: modified = parsed.isoformat()
            except (TypeError, ValueError):
                if name == "published": published = None
                else: modified = None
    title = cna.get("title")
    summary = _english_text(cna.get("descriptions"))
    return {"external_key": cve_id, "cve_ids": (cve_id,),
        "title": (title if isinstance(title, str) and title.strip() else cve_id)[:2048],
        "summary": summary, "severity": severity, "published_at": published,
        "source_modified_at": modified, "product_match": product_match,
        "affected": affected, "fixed": fixed,
        "raw": record, "source_status": "active"}


def parse_vulnerabilities_json(value):
    """Normalize Apache's official CVE 4.0 and CVE 5 JSON snapshot."""
    if not isinstance(value, list) or not value or len(value) > MAX_RECORDS:
        raise ValueError("apache_httpd_json_invalid")
    rows = []
    seen = set()
    for record in value:
        if not isinstance(record, dict):
            raise ValueError("apache_httpd_record_invalid")
        if "containers" in record:
            metadata = record.get("cveMetadata", {})
            if not isinstance(metadata, dict):
                raise ValueError("apache_httpd_v5_metadata_invalid")
            state = metadata.get("state")
            raw_id = metadata.get("cveId")
        else:
            metadata = record.get("CVE_data_meta", {})
            if not isinstance(metadata, dict):
                raise ValueError("apache_httpd_legacy_metadata_invalid")
            state = metadata.get("STATE")
            raw_id = metadata.get("ID")
        try:
            cve_id = normalize_cve_id(raw_id)
        except ValueError:
            raise ValueError("apache_httpd_cve_id_invalid") from None
        if cve_id in seen:
            raise ValueError("apache_httpd_duplicate_cve")
        seen.add(cve_id)
        try:
            item = (_apache_record_v5(record, cve_id) if "containers" in record
                    else _apache_record_legacy(record, cve_id))
        except ValueError:
            raise
        if not item["product_match"]:
            continue
        if state in {"PUBLIC", "PUBLISHED"}:
            item["source_status"] = "active"
        else:
            item.update(source_status="unpublished", cve_ids=(), severity=None,
                        published_at=None, source_modified_at=None, affected=[], fixed=[])
        rows.append(item)
    if not rows:
        raise ValueError("apache_httpd_json_no_public_records")
    return rows


class ApacheHTTPDAdvisorySource:
    source_id = "apache-httpd"

    def __init__(self, http=None):
        self.http = http or SafeHTTPClient()
        self.last_response_bytes = 0
        self.etag = None
        self.last_modified = None
        self.snapshot_sha256 = None

    def fetch_advisories(self, *, etag=None, last_modified=None):
        headers = {}
        if isinstance(etag, str) and 0 < len(etag) <= 512:
            headers["If-None-Match"] = etag
        if isinstance(last_modified, str) and 0 < len(last_modified) <= 128:
            headers["If-Modified-Since"] = last_modified
        response = self.http.get(self.source_id, INDEX_URL, allowed_hosts=HOSTS,
            max_bytes=MAX_INDEX_BYTES, timeout=30, headers=headers,
            allow_not_modified=bool(headers))
        self.last_response_bytes = len(response.body)
        self.etag = response.headers.get("ETag") or etag
        self.last_modified = response.headers.get("Last-Modified") or last_modified
        if response.status == 304:
            return None
        try:
            value = json.loads(response.body.decode("utf-8"))
        except UnicodeDecodeError:
            raise ValueError("apache_httpd_json_encoding_invalid") from None
        except ValueError:
            raise ValueError("apache_httpd_json_invalid") from None
        self.snapshot_sha256 = sha256(response.body).hexdigest()
        advisories = parse_vulnerabilities_json(value)
        if not advisories:
            raise ValueError("apache_httpd_json_empty")
        return advisories
