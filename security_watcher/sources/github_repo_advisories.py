"""Published GitHub repository advisories for selected upstream projects.

GitHub's repository-advisory REST listing currently returns 404 for these public
repositories without the required repository token. This adapter uses the
public, official rendered listing/detail pages, with strict repository paths,
bounded pages and an explicit layout-drift failure.
"""

from __future__ import annotations

from html import unescape
from html.parser import HTMLParser
import re
from urllib.parse import urljoin, urlsplit

from ..models import normalize_cve_id
from .http import SafeHTTPClient

HOSTS = frozenset({"github.com"})
REPOSITORIES = {
    # PHP's upstream security team publishes GHSA advisories in php/php-src.
    "php": ("php", "php-src", "php"),
    # MariaDB's upstream security advisories are published in MariaDB/server.
    "mariadb": ("MariaDB", "server", "mariadb"),
    "caddy": ("caddyserver", "caddy", "caddy"),
    "opnsense": ("opnsense", "core", "opnsense"),
    "stalwart": ("stalwartlabs", "stalwart", "stalwart"),
}
GHSA = re.compile(r"GHSA-[23456789cfghjmpqrvwx]{4}-[23456789cfghjmpqrvwx]{4}-[23456789cfghjmpqrvwx]{4}", re.I)
CVE = re.compile(r"CVE-[0-9]{4}-[0-9]{4,}", re.I)
_VOID_TAGS = {"area", "base", "br", "col", "embed", "hr", "img", "input", "link",
              "meta", "param", "source", "track", "wbr"}


class _MarkdownDescription(HTMLParser):
    def __init__(self):
        super().__init__(convert_charrefs=True)
        self.depth = 0
        self.parts = []

    def handle_starttag(self, tag, attrs):
        attrs = dict(attrs)
        if self.depth == 0 and tag == "div":
            classes = set(attrs.get("class", "").split())
            if {"markdown-body", "comment-body"}.issubset(classes):
                self.depth = 1
                return
        if self.depth and tag not in _VOID_TAGS:
            self.depth += 1

    def handle_startendtag(self, tag, attrs):
        return

    def handle_endtag(self, tag):
        if self.depth:
            self.depth -= 1

    def handle_data(self, data):
        if self.depth:
            self.parts.append(data)

    def text(self):
        return " ".join(" ".join(self.parts).split())


class _ListingParser(HTMLParser):
    def __init__(self, owner, repo):
        super().__init__(convert_charrefs=True)
        self.owner, self.repo = owner, repo
        self.items = []
        self.current = None
        self.next_page = None
        self.capture_title = False

    def handle_starttag(self, tag, attrs):
        attrs = dict(attrs)
        if tag == "a":
            href = attrs.get("href", "")
            rel = attrs.get("rel", "").split()
            path = f"/{self.owner}/{self.repo}/security/advisories/"
            match = re.fullmatch(re.escape(path) + r"(GHSA-[A-Za-z0-9-]+)", href, re.I)
            if match and GHSA.fullmatch(match.group(1)):
                if self.current:
                    self.items.append(self.current)
                self.current = {"id": match.group(1).upper(), "url": "https://github.com" + href,
                                "title": [], "published_at": None, "severity": None}
                self.capture_title = True
            elif "next" in rel:
                parsed = urlsplit(urljoin("https://github.com", href))
                expected = f"/{self.owner}/{self.repo}/security/advisories"
                page = re.fullmatch(r"\?page=([1-9][0-9]{0,3})", "?" + parsed.query)
                if parsed.scheme == "https" and parsed.hostname == "github.com" and parsed.path == expected and page:
                    self.next_page = int(page.group(1))
        elif tag == "relative-time" and self.current:
            value = attrs.get("datetime")
            if isinstance(value, str) and re.fullmatch(r"20\d\d-\d\d-\d\dT\d\d:\d\d:\d\dZ", value):
                self.current["published_at"] = value
        elif tag == "span" and self.current:
            title = attrs.get("title", "")
            match = re.fullmatch(r"Severity:\s*(critical|high|moderate|low)", title, re.I)
            if match:
                self.current["severity"] = match.group(1).lower()

    def handle_endtag(self, tag):
        if tag == "a" and self.capture_title:
            self.capture_title = False

    def handle_data(self, data):
        if self.current is not None and self.capture_title:
            self.current["title"].append(data)

    def close(self):
        super().close()
        if self.current:
            self.items.append(self.current)
            self.current = None


def _section(html, heading):
    pattern = (r"<h2[^>]*>\s*" + re.escape(heading)
               + r"\s*</h2>\s*<div[^>]*>(.*?)</div>")
    match = re.search(pattern, html, re.I | re.S)
    if not match:
        return None
    return " ".join(unescape(re.sub(r"<[^>]*>", " ", match.group(1))).split())


def _version_claims(affected, patched):
    # Keep upstream range text intact; only normalize an exact patched version
    # where GitHub labels it as such. Comparator semantics are not flattened.
    fixed = []
    if patched and patched.casefold() not in {"none", "not affected", "not applicable"}:
        for value in (part.strip() for part in patched.split(",")):
            if re.fullmatch(r"[0-9]+(?:\.[0-9]+){1,3}(?:p[0-9]+|[-+][A-Za-z0-9.-]+)?", value, re.I):
                numeric = re.match(r"[0-9]+(?:\.[0-9]+){1,2}", value).group(0)
                fixed.append({"introduced": None, "last_affected": None,
                              "branch": ".".join(numeric.split(".")[:2]), "fixed": value})
    return {"affected_text": affected, "fixed": fixed}


class GitHubRepositoryAdvisorySource:
    def __init__(self, product_id, http=None):
        if product_id not in REPOSITORIES:
            raise ValueError("github_advisory_product_invalid")
        self.source_id = product_id
        self.owner, self.repo, self.catalog_product_id = REPOSITORIES[product_id]
        self.http = http or SafeHTTPClient()
        self.last_response_bytes = 0

    def listing_url(self, page):
        if type(page) is not int or not 1 <= page <= 1000:
            raise ValueError("github_advisory_page_invalid")
        return f"https://github.com/{self.owner}/{self.repo}/security/advisories?page={page}"

    def fetch_listing(self, page=1):
        response = self.http.get(self.source_id, self.listing_url(page), allowed_hosts=HOSTS,
                                 max_bytes=4_000_000, timeout=25, headers={"Accept": "text/html"})
        self.last_response_bytes = len(response.body)
        try:
            html = response.body.decode("utf-8")
        except UnicodeDecodeError:
            raise ValueError("github_advisory_listing_encoding_invalid") from None
        parser = _ListingParser(self.owner, self.repo)
        parser.feed(html)
        parser.close()
        if not parser.items:
            raise ValueError("github_advisory_listing_layout_changed")
        output = []
        for item in parser.items:
            item["title"] = " ".join(" ".join(item["title"]).split())[:2048]
            output.append(item)
        return output, parser.next_page

    def fetch_advisory(self, ghsa_id):
        if not isinstance(ghsa_id, str) or not GHSA.fullmatch(ghsa_id):
            raise ValueError("github_advisory_id_invalid")
        path = f"/{self.owner}/{self.repo}/security/advisories/{ghsa_id.upper()}"
        response = self.http.get(self.source_id, "https://github.com" + path, allowed_hosts=HOSTS,
                                 max_bytes=4_000_000, timeout=25, headers={"Accept": "text/html"})
        self.last_response_bytes += len(response.body)
        try:
            html = response.body.decode("utf-8")
        except UnicodeDecodeError:
            raise ValueError("github_advisory_detail_encoding_invalid") from None
        if f"{self.owner}/{self.repo}/security/advisories/{ghsa_id.upper()}" not in html:
            raise ValueError("github_advisory_detail_identity_mismatch")
        description = _MarkdownDescription()
        description.feed(html)
        description.close()
        summary = description.text()
        if not summary:
            raise ValueError("github_advisory_description_missing")
        cve_section = re.search(r"<h3[^>]*>\s*CVE ID\s*</h3>\s*<div[^>]*>(.*?)</div>",
                                html, re.I | re.S)
        cve_values = CVE.findall(unescape(re.sub(r"<[^>]*>", " ", cve_section.group(1)))) if cve_section else []
        cve_ids = tuple(sorted({normalize_cve_id(item) for item in cve_values}))
        affected = _section(html, "Affected versions")
        patched = _section(html, "Patched versions")
        versions = _version_claims(affected, patched)
        time_match = re.search(r"<relative-time[^>]*datetime=[\"'](20\d\d-\d\d-\d\dT\d\d:\d\d:\d\dZ)[\"']", html, re.I)
        title_match = re.search(r"<h1[^>]*>(.*?)</h1>", html, re.I | re.S)
        title = " ".join(unescape(re.sub(r"<[^>]*>", " ", title_match.group(1))).split()) if title_match else ghsa_id.upper()
        severity_match = re.search(r"Severity:\s*(critical|high|moderate|low)", html, re.I)
        return {"external_key": ghsa_id.upper(), "cve_ids": cve_ids,
                "title": title[:2048], "summary": summary[:100_000],
                "published_at": time_match.group(1) if time_match else None,
                "severity": severity_match.group(1).lower() if severity_match else None,
                "affected_text": affected, "fixed": versions["fixed"],
                "raw": {"ghsa_id": ghsa_id.upper(),
                        "vendor_severity": severity_match.group(1).lower() if severity_match else None,
                        "affected_versions": affected,
                        "patched_versions": patched, "description": summary[:100_000],
                        "html_url": "https://github.com" + path}}
