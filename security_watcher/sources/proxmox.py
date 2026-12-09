"""Proxmox VE's official security-advisory thread on forum.proxmox.com."""

from __future__ import annotations

from datetime import datetime
from html.parser import HTMLParser
import re
from urllib.parse import urlsplit

from ..models import normalize_cve_id
from .http import SafeHTTPClient

HOSTS = frozenset({"forum.proxmox.com"})
THREAD = "https://forum.proxmox.com/threads/proxmox-virtual-environment-security-advisories.149331/"
PSA = re.compile(r"\bPSA-(20\d{2})-(\d{3,6})(?:-([1-9]\d?))?\b", re.I)
CVE = re.compile(r"\bCVE-[0-9]{4}-[0-9]{4,}\b", re.I)
DATE = re.compile(r"\b(?:Advisory\s+date|Date)\s*:\s*(20\d{2}-\d{2}-\d{2})\b", re.I)
PACKAGE = re.compile(r"\bPackages?\s*:\s*([^\n]{1,500})", re.I)
PVE_PACKAGE = re.compile(r"^(?:pve-|libpve-|proxmox-ve(?:$|-)|proxmox-kernel(?:$|-)|qemu-server$|novnc-pve$|proxmox-widget-toolkit$|proxmox-yew-comp$)", re.I)
PVE_FIX_PACKAGE = re.compile(r"(?:^\s*[-\u2022]\s*|\s[-\u2022]\s*)((?:pve-|libpve-|proxmox-ve|proxmox-kernel)[A-Za-z0-9.+_-]*|qemu-server|novnc-pve|proxmox-widget-toolkit|proxmox-yew-comp|rrdcached)\s*>=\s*([0-9][0-9A-Za-z.+~:-]*)", re.I)
_VOID = {"area", "base", "br", "col", "embed", "hr", "img", "input", "link", "meta", "param", "source", "track", "wbr"}


class _ThreadParser(HTMLParser):
    def __init__(self):
        super().__init__(convert_charrefs=True)
        self.articles = []
        self.current = None
        self.depth = 0
        self.pages = set()

    def handle_starttag(self, tag, attrs):
        attrs = dict(attrs)
        if tag == "a":
            href = attrs.get("href", "")
            parts = urlsplit(href)
            if parts.hostname not in {None, "forum.proxmox.com"}:
                return
            match = re.search(r"(?:^|/)page-(\d+)(?:/|$)", parts.path)
            if not match:
                match = re.fullmatch(r"page=(\d+)", parts.query)
            if match:
                candidate = int(match.group(1))
                if 1 <= candidate <= 1000:
                    self.pages.add(candidate)
        if tag == "article" and self.current is None and "message-body" in attrs.get("class", "").split():
            self.current = []
            self.depth = 1
            return
        if self.current is not None:
            if tag in {"br", "p", "div", "li", "blockquote", "h1", "h2", "h3"}:
                self.current.append("\n")
            if tag not in _VOID:
                self.depth += 1

    def handle_startendtag(self, tag, attrs):
        if self.current is not None and tag in {"br", "p", "div", "li"}:
            self.current.append("\n")

    def handle_data(self, data):
        if self.current is not None:
            self.current.append(data)

    def handle_endtag(self, tag):
        if self.current is None:
            return
        if tag in {"p", "div", "li", "blockquote", "h1", "h2", "h3"}:
            self.current.append("\n")
        if tag not in _VOID:
            self.depth -= 1
        if tag == "article" and self.depth <= 0:
            self.articles.append("".join(self.current))
            self.current = None
            self.depth = 0

    def close(self):
        super().close()
        if self.current is not None:
            self.articles.append("".join(self.current))
            self.current = None


def _clean_lines(text):
    return [" ".join(line.split()) for line in text.replace("\xa0", " ").splitlines()
            if line.strip()]


def _field(lines, pattern):
    for line in lines:
        match = pattern.search(line)
        if match:
            return match.group(1).strip().rstrip(".")
    return None


def _valid_date(value):
    if not value:
        return None
    try:
        return datetime.strptime(value, "%Y-%m-%d").date().isoformat()
    except ValueError:
        return None


def _is_pve_fixed(item):
    package = item.get("package") or ""
    if PVE_PACKAGE.match(package):
        return True
    # rrdcached is shared by PVE and PMG; the vendor's +pve build suffix is
    # the explicit evidence needed to assign this fix to Proxmox VE.
    return package.casefold() == "rrdcached" and bool(
        re.search(r"\+pve[0-9A-Za-z.-]*$", item.get("fixed", ""), re.I))


def _parse_article(text):
    lines = _clean_lines(text)
    flat = " ".join(lines)
    psa_match = PSA.search(flat)
    if not psa_match:
        return None
    psa_id = f"PSA-{psa_match.group(1)}-{psa_match.group(2)}"
    subject = re.search(r"\bSubject\s*:\s*PSA-[0-9]{4}-[0-9]{3,6}(?:-[1-9][0-9]?)?\s*:\s*(.{1,300}?)(?=\s+(?:Advisory\s+date|Packages)\s*:|\s+PSA-[0-9]{4}-|$)", flat, re.I)
    title = subject.group(1).strip() if subject else f"Proxmox security advisory {psa_id}"
    cves = tuple(sorted({normalize_cve_id(item) for item in CVE.findall(flat)}))
    date_match = DATE.search(flat)
    published_at = _valid_date(date_match.group(1) if date_match else None)
    package_value = _field(lines, PACKAGE)
    packages = [item.strip().strip(".,") for item in re.split(r"[,;]", package_value or "") if item.strip()]
    fixed = []
    fixed_section = re.search(r"\bFixed\s+in\s*:\s*(.*)$", flat, re.I)
    if fixed_section:
        # XenForo flattens the publisher's bullet list into one text run.
        # Parse package/version pairs only; never attribute unrelated prose.
        for match in PVE_FIX_PACKAGE.finditer(fixed_section.group(1)):
            fixed.append({"package": match.group(1), "fixed": match.group(2)})
    pve_packages = [name for name in packages if PVE_PACKAGE.match(name)]
    # Association requires an explicit package mapped to Proxmox VE. Generic
    # prose mentioning VE cannot turn a PBS/PDM/PMG-only PSA into a PVE match.
    product_match = bool(pve_packages) or any(_is_pve_fixed(item) for item in fixed)
    fixed = [item for item in fixed if item["package"] is None or _is_pve_fixed(item)]
    return {"external_key": psa_id, "revision": psa_match.group(3), "cve_ids": cves,
            "published_at": published_at,
            "packages": packages, "fixed": fixed, "product_match": product_match,
            "title": title[:2048],
            "summary": f"Official Proxmox security advisory {psa_id}: {title}"[:100_000],
            "raw": {"psa_id": psa_id, "revision": psa_match.group(3),
                    "cve_ids": list(cves), "advisory_date": published_at,
                    "packages": packages, "fixed": fixed}}


def parse_thread_page(html, page=1):
    parser = _ThreadParser()
    parser.feed(html)
    parser.close()
    records = []
    seen = set()
    for article in parser.articles:
        item = _parse_article(article)
        if item and item["external_key"] not in seen:
            seen.add(item["external_key"])
            records.append(item)
    if not records:
        raise ValueError("proxmox_thread_layout_changed")
    next_page = min((candidate for candidate in parser.pages if candidate > page), default=None)
    return records, next_page


class ProxmoxAdvisorySource:
    source_id = "proxmox-ve"

    def __init__(self, http=None):
        self.http = http or SafeHTTPClient()
        self.last_response_bytes = 0

    @staticmethod
    def page_url(page):
        if type(page) is not int or not 1 <= page <= 1000:
            raise ValueError("proxmox_page_invalid")
        return THREAD if page == 1 else THREAD + f"page-{page}"

    def fetch_listing(self, page=1):
        response = self.http.get(self.source_id, self.page_url(page), allowed_hosts=HOSTS,
                                 max_bytes=4_000_000, timeout=25,
                                 headers={"Accept": "text/html"})
        self.last_response_bytes = len(response.body)
        try:
            html = response.body.decode("utf-8")
        except UnicodeDecodeError:
            raise ValueError("proxmox_thread_encoding_invalid") from None
        return parse_thread_page(html, page)
