"""Bounded parser for the official FreeBSD Ports VuXML snapshot."""

from __future__ import annotations

from io import BytesIO
import re
import uuid
from xml.etree import ElementTree as ET

from .http import SafeHTTPClient

HOSTS = frozenset({"vuxml.freebsd.org"})
URL = "https://vuxml.freebsd.org/freebsd/vuln.xml"
NS = "http://www.vuxml.org/apps/vuxml-1"
TAG = lambda name: f"{{{NS}}}{name}"
MAX_BYTES = 20_000_000
MAX_ENTRIES = 10_000
MAX_CVES = 1_000
MAX_PACKAGE_GROUPS = 100
MAX_NAMES_PER_GROUP = 100
MAX_RANGES_PER_GROUP = 100
MAX_RANGE_CLAIMS = 5_000
PACKAGE = re.compile(r"^[A-Za-z0-9][A-Za-z0-9+_.-]{0,254}$")
VERSION = re.compile(r"^[^\s<>]{1,256}$")
RANGE_OPERATORS = frozenset({"eq", "ge", "gt", "le", "lt"})
DOCTYPE = re.compile(
    rb'<!DOCTYPE vuxml PUBLIC "-//vuxml.org//DTD VuXML 1\.1//EN" '
    rb'"http://www\.vuxml\.org/dtd/vuxml-1/vuxml-11\.dtd"\s*\['
    rb'(?:\s*<!ENTITY vuln-(20\d{2}) SYSTEM "vuln/20\d{2}\.xml">)*\s*\]\s*>'
)
ENTITY_REF = re.compile(rb"&(?!amp;|lt;|gt;|apos;|quot;|#(?:[0-9]+|x[0-9A-Fa-f]+);)")


def _text(element, limit=20_000):
    if element is None:
        return ""
    value = " ".join(" ".join(element.itertext()).split())
    if len(value) > limit:
        raise ValueError("vuxml_text_too_large")
    return value


def _date(value):
    if not value:
        return None
    value = value.strip()
    if not re.fullmatch(r"\d{4}-\d{2}-\d{2}", value):
        raise ValueError("vuxml_date_invalid")
    from datetime import date
    try:
        date.fromisoformat(value)
    except ValueError:
        raise ValueError("vuxml_date_invalid") from None
    return value


def _safe_xml_bytes(payload):
    if not isinstance(payload, bytes) or len(payload) > MAX_BYTES:
        raise ValueError("vuxml_document_invalid")
    # VuXML's compiled snapshot carries an external-entity DTD header even
    # though all historical entries are already expanded into the body. Remove
    # that declaration and prohibit any entity refs before the XML parser sees
    # the document; ElementTree is never asked to resolve external resources.
    start = payload.find(b"<!DOCTYPE")
    if start < 0:
        raise ValueError("vuxml_doctype_missing")
    end = payload.find(b"]>", start)
    if end < 0 or end - start > 20_000:
        raise ValueError("vuxml_doctype_invalid")
    declaration = payload[start:end + 2]
    if not DOCTYPE.fullmatch(declaration):
        raise ValueError("vuxml_doctype_invalid")
    cleaned = payload[:start] + payload[end + 2:]
    if b"<!DOCTYPE" in cleaned or b"<!ENTITY" in cleaned or ENTITY_REF.search(cleaned):
        raise ValueError("vuxml_entity_refused")
    return cleaned


def _parse_vulnerability(element):
    vid = element.attrib.get("vid", "").lower()
    try:
        vid = str(uuid.UUID(vid))
    except (ValueError, AttributeError):
        raise ValueError("vuxml_id_invalid") from None
    topic = _text(element.find(TAG("topic")), 2048) or f"FreeBSD VuXML {vid}"
    description = element.find(TAG("description"))
    body = (next((child for child in list(description)
                  if child.tag.rsplit("}", 1)[-1] == "body"), None)
            if description is not None else None)
    full_summary = " " if body is None else " ".join(" ".join(body.itertext()).split())
    summary = full_summary[:20_000]
    references = element.find(TAG("references"))
    cves = set()
    other_names = set()
    if references is not None:
        for item in references.findall(TAG("cvename")):
            value = _text(item, 64).upper()
            if not re.fullmatch(r"CVE-[0-9]{4}-[0-9]{4,}", value):
                if value:
                    other_names.add(value)
                continue
            cves.add(value)
            if len(cves) > MAX_CVES:
                raise ValueError("vuxml_cve_list_too_large")
    groups = []
    affects = element.find(TAG("affects"))
    if affects is not None:
        package_elements = affects.findall(TAG("package"))
        if len(package_elements) > MAX_PACKAGE_GROUPS:
            raise ValueError("vuxml_package_groups_too_large")
        for package_element in package_elements:
            names = sorted({_text(item, 255) for item in package_element.findall(TAG("name"))})
            names = [name for name in names if PACKAGE.fullmatch(name)]
            range_elements = package_element.findall(TAG("range"))
            if len(names) > MAX_NAMES_PER_GROUP or len(range_elements) > MAX_RANGES_PER_GROUP:
                raise ValueError("vuxml_package_range_too_large")
            ranges = []
            for range_element in range_elements:
                bounds = []
                for bound in list(range_element):
                    operator = bound.tag.rsplit("}", 1)[-1]
                    value = _text(bound, 256)
                    if operator not in RANGE_OPERATORS:
                        raise ValueError("vuxml_comparator_invalid")
                    if not VERSION.fullmatch(value):
                        raise ValueError("vuxml_version_invalid")
                    bounds.append({"operator": operator, "version": value})
                operators = [item["operator"] for item in bounds]
                if len(set(operators)) != len(operators):
                    raise ValueError("vuxml_comparator_duplicate")
                if "eq" in operators and len(bounds) != 1:
                    raise ValueError("vuxml_exact_range_conflict")
                if bounds:
                    ranges.append(bounds)
            if names:
                groups.append({"names": names, "ranges": ranges})
    dates = element.find(TAG("dates"))
    def field_date(name):
        return _date(_text(dates.find(TAG(name)), 32) if dates is not None else None)
    return {
        "advisory_id": vid,
        "title": topic,
        "summary": summary,
        "summary_truncated": len(full_summary) > len(summary),
        "cve_ids": sorted(cves),
        "other_vulnerability_names": sorted(other_names),
        "packages": groups,
        "discovery_date": field_date("discovery"),
        "entry_date": field_date("entry"),
        "modified_date": field_date("modified"),
        "cancelled": element.find(TAG("cancelled")) is not None,
    }


def parse_vuxml(payload):
    """Return current/withdrawn VuXML rows without resolving DTD or entities."""
    cleaned = _safe_xml_bytes(payload)
    records = []
    seen = set()
    root_seen = False
    try:
        for event, element in ET.iterparse(BytesIO(cleaned), events=("start", "end")):
            if not root_seen and event == "start":
                if element.tag != TAG("vuxml"):
                    raise ValueError("vuxml_root_invalid")
                root_seen = True
            if event != "end" or element.tag != TAG("vuln"):
                continue
            record = _parse_vulnerability(element)
            if record["advisory_id"] in seen:
                raise ValueError("vuxml_duplicate_id")
            seen.add(record["advisory_id"])
            records.append(record)
            if len(records) > MAX_ENTRIES:
                raise ValueError("vuxml_too_many_entries")
            element.clear()
    except ET.ParseError:
        raise ValueError("vuxml_xml_invalid") from None
    if not root_seen or not records:
        raise ValueError("vuxml_document_empty")
    return records


class FreeBSDVuXMLSource:
    source_id = "freebsd-vuxml"

    def __init__(self, http=None):
        self.http = http or SafeHTTPClient()
        self.last_response_bytes = 0

    def fetch(self, *, etag=None, last_modified=None):
        headers = {}
        if isinstance(etag, str) and 0 < len(etag) <= 512:
            headers["If-None-Match"] = etag
        if isinstance(last_modified, str) and 0 < len(last_modified) <= 128:
            headers["If-Modified-Since"] = last_modified
        response = self.http.get(self.source_id, URL, allowed_hosts=HOSTS,
            max_bytes=MAX_BYTES, timeout=90, headers=headers,
            allow_not_modified=bool(headers))
        self.last_response_bytes = len(response.body)
        next_etag = response.headers.get("ETag") or etag
        next_modified = response.headers.get("Last-Modified") or last_modified
        if response.status == 304:
            return None, next_etag, next_modified
        return parse_vuxml(response.body), next_etag, next_modified
