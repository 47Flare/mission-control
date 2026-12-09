from __future__ import annotations

from datetime import datetime, timedelta, timezone
from contextlib import contextmanager
from io import BytesIO
import base64
import json
import os
import unittest
from urllib.error import HTTPError
from urllib.parse import parse_qs, urlsplit
from unittest.mock import patch
from urllib.request import ProxyHandler

from security_watcher.models import DEFAULT_PRODUCTS, Vulnerability, stable_advisory_id
from security_watcher.repository import SecurityWatcherRepository
from security_watcher.sources.cve_program import CVEProgramSource, linux_kernel_cna_details, record_path
from security_watcher.sources.debian import DebianSecurityTrackerSource
from security_watcher.sources.debian_advisories import parse_advisory_list
from security_watcher.sources.freebsd import parse_advisory_index, parse_signed_advisory
from security_watcher.sources.freebsd_vuxml import parse_vuxml
from security_watcher.sources.freebsd_vuxml import FreeBSDVuXMLSource
from security_watcher.sources.github_repo_advisories import GitHubRepositoryAdvisorySource
from security_watcher.sources.apache_httpd import parse_advisories as parse_apache_advisories, parse_vulnerabilities_json
from security_watcher.sources.nginx import parse_advisories
from security_watcher.sources.openssl import parse_vulnerabilities
from security_watcher.sources.openssh import parse_security_page
from security_watcher.sources.proxmox import ProxmoxAdvisorySource, parse_thread_page
from security_watcher.sources.http import FeedError, JSONObjectStream, SafeHTTPClient, _validate_url
from security_watcher.sources.nvd import NVDSource, parse_nvd_record
from security_watcher.sources.ubuntu_osv import UbuntuOSVSource, _queries, cve_ids_from_osv
from security_watcher.sources.ubuntu_usn import UbuntuUSNVEXSource, parse_usn_feed, parse_usn_index, parse_usn_vex
from security_watcher.sync import SecurityWatcherSyncService
from tests.test_security_watcher_repository import TemporaryPluginStore


class Config:
    def get(self, key):
        return False if key.endswith("auto_sync") else None

    def get_secret(self, _key):
        return None


class FakeSource:
    def __init__(self, source_id):
        self.source_id = source_id

    def fetch_modified_page(self, *_args, **_kwargs):
        return [], 0

    def fetch_published_page(self, *args, **kwargs):
        return self.fetch_modified_page(*args, **kwargs)

    def fetch(self, *args, **kwargs):
        if self.source_id == "cisa-kev":
            raise FeedError(self.source_id, "network_unavailable")
        if self.source_id == "ubuntu":
            return []
        return {"catalog_version": "1", "entries": []}

    def iter_tracked_package_records(self, _packages, *, last_modified=None):
        class Records:
            last_modified = "Wed, 09 Dec 2026 10:28:16 GMT"

            def __iter__(self):
                return iter(())
        return Records()

    def fetch_batch(self, _ids):
        return []

    def iter_delta_changes(self, *, after_time=None):
        self.latest_delta_time = after_time or "2026-12-09T00:00:00Z"
        return iter(())


class PaginatedNVD(FakeSource):
    def __init__(self):
        super().__init__("nvd")
        self.offsets = []

    def fetch_modified_page(self, _start, _end, *, start_index, api_key=None):
        self.offsets.append(start_index)
        cve = "CVE-2025-12345" if start_index == 0 else "CVE-2025-12346"
        vulnerability = Vulnerability(cve, source_modified_at="2026-12-09T00:00:00Z")
        return [(vulnerability, {"summary": "fixture", "cvss": [], "cpe_matches": []})], 2


class PaginatedKEV(FakeSource):
    def __init__(self):
        super().__init__("cisa-kev")
        self.calls = 0

    def fetch(self):
        self.calls += 1
        return {"catalog_version": "kev-v1", "entries": [
            {"cve_id": f"CVE-2025-{12345 + index}"}
            for index in range(10_001)
        ]}


class MissingCVEProgram(FakeSource):
    def __init__(self):
        super().__init__("cve-program")
        self.requested = []

    def fetch(self, cve_id):
        self.requested.append(cve_id)
        if cve_id.endswith("12345"):
            raise FeedError("cve-program", "http_404")
        vuln = Vulnerability(cve_id, source_modified_at="2026-12-09T00:00:00Z")
        return vuln, {"cveMetadata": {"cveId": cve_id}}, {"summary": "fixture"}, "https://example.test"


class InterruptibleNVD(FakeSource):
    def __init__(self):
        super().__init__("nvd")
        self.offsets = []

    def fetch_modified_page(self, _start, _end, *, start_index, api_key=None):
        self.offsets.append(start_index)
        rows = []
        for year_number in ("12345", "12346"):
            vuln = Vulnerability(f"CVE-2025-{year_number}",
                                 source_modified_at="2026-12-09T00:00:00Z")
            rows.append((vuln, {"summary": "fixture", "cvss": [], "cpe_matches": []}))
        return rows, len(rows)


class RateLimitedCISA(FakeSource):
    def __init__(self):
        super().__init__("cisa-kev")
        self.calls = 0

    def fetch(self):
        self.calls += 1
        if self.calls == 1:
            raise FeedError("cisa-kev", "http_429")
        return {"catalog_version": "2", "entries": []}


class PaginatedUbuntu(FakeSource):
    def __init__(self):
        super().__init__("ubuntu")
        self.page = 0
        self.detail_calls = 0

    def build_queries(self, _packages, _releases):
        return [{"package": {"name": "linux", "ecosystem": "Ubuntu:24.04:LTS"}}]

    def query_batch(self, queries):
        self.assert_queries = queries
        self.page += 1
        token = "next" if self.page == 1 else None
        return [{"vulns": [{"id": "USN-1000-1", "modified": "2026-12-09"}],
                 "next_page_token": token}]

    def fetch_vulnerability(self, _vuln_id):
        self.detail_calls += 1
        record = {
            "id": "USN-1000-1", "summary": "Ubuntu security notice",
            "details": "Synthetic security update.", "aliases": [], "published": "2026-12-09T00:00:00Z",
            "modified": "2026-12-09T01:00:00Z",
            "affected": [{"package": {"name": "linux", "ecosystem": "Ubuntu:24.04:LTS"},
                           "ranges": [{"type": "ECOSYSTEM", "events": [
                               {"introduced": "0"}, {"fixed": "6.8.0-1"}]}]}],
        }
        if self.detail_calls > 1:
            record["upstream"] = ["CVE-2025-12345"]
        return record


class SyncOrchestrationTests(unittest.TestCase):
    def setUp(self):
        import tempfile
        from pathlib import Path
        self.temp = tempfile.TemporaryDirectory()
        store = TemporaryPluginStore(Path(self.temp.name) / "plugin.sqlite3")
        self.repo = SecurityWatcherRepository(store)
        self.repo.migrate()
        self.repo.seed_products(DEFAULT_PRODUCTS)
        self.now = datetime(2026, 12, 9, tzinfo=timezone.utc)
        self.sources = {name: FakeSource(name) for name in
                        ("nvd", "cve-program", "cisa-kev", "first-epss", "debian", "ubuntu", "ubuntu-usn", "freebsd", "nginx", "apache-httpd", "caddy", "opnsense", "stalwart", "openssl", "openssh", "php", "mariadb", "linux-kernel", "proxmox-ve")}
        self.service = SecurityWatcherSyncService(
            repository=self.repo, configuration=Config(), sources=self.sources,
            clock=lambda: self.now,
        )

    def tearDown(self):
        self.temp.cleanup()

    def test_feed_failures_are_isolated_and_worker_processes_one_source_per_tick(self):
        self.repo.request_sync(("cisa-kev", "debian"))
        first = self.service.sync_due_sources()
        self.assertEqual(first["cisa-kev"]["status"], "failed")
        self.now = self.now.replace(minute=1)
        second = self.service.sync_due_sources()
        self.assertEqual(second["debian"]["status"], "healthy")
        self.assertEqual(self.repo.source_health_for("cisa-kev")["status"], "failed")
        self.assertEqual(self.repo.source_health_for("debian")["status"], "healthy")

    def test_rate_limit_cooldown_does_not_advance_cursor_and_recovers(self):
        source = RateLimitedCISA()
        self.sources["cisa-kev"] = source
        self.repo.request_sync(("cisa-kev",))
        first = self.service.sync_due_sources()
        self.assertEqual(first["cisa-kev"]["error_code"], "http_429")
        self.assertEqual(self.repo.source_sync_states(("cisa-kev",))["cisa-kev"]["cursor"], None)
        self.now += timedelta(minutes=14)
        self.assertEqual(self.service.sync_due_sources(), {})
        self.now += timedelta(minutes=1)
        second = self.service.sync_due_sources()
        self.assertEqual(second["cisa-kev"]["status"], "healthy")
        self.assertEqual(source.calls, 2)

    def test_interrupted_nvd_page_replays_idempotently_without_cursor_loss(self):
        source = InterruptibleNVD()
        self.sources["nvd"] = source
        self.repo.request_sync(("nvd",))
        original = self.repo.upsert_vulnerability
        calls = 0

        def interrupted(*args, **kwargs):
            nonlocal calls
            calls += 1
            if calls == 2:
                raise RuntimeError("synthetic worker interruption")
            return original(*args, **kwargs)

        self.repo.upsert_vulnerability = interrupted
        failed = self.service.sync_due_sources()
        self.assertEqual(failed["nvd"]["status"], "failed")
        self.assertIsNone(self.repo.source_sync_states(("nvd",))["nvd"]["cursor"])
        self.repo.upsert_vulnerability = original
        self.now += timedelta(minutes=15)
        succeeded = self.service.sync_due_sources()
        self.assertEqual(succeeded["nvd"]["status"], "healthy")
        self.assertEqual(source.offsets, [0, 0])
        db = self.repo.store.connect()
        try:
            observations = db.execute("SELECT COUNT(*) FROM vulnerability_observations").fetchone()[0]
        finally:
            db.close()
        self.assertEqual(observations, 2)

    def test_nvd_bootstrap_backfills_from_first_year_in_api_sized_windows(self):
        class CaptureNVD(FakeSource):
            def __init__(self):
                super().__init__("nvd")
                self.windows = []

            def fetch_modified_page(self, start, end, *, start_index, api_key=None):
                self.windows.append((start, end, start_index))
                return [], 0

        source = CaptureNVD()
        self.sources["nvd"] = source
        self.repo.request_sync(("nvd",))
        self.service.sync_due_sources()
        state = self.repo.source_sync_states(("nvd",))["nvd"]
        cursor = json.loads(state["cursor"])
        self.assertEqual(source.windows[0][0], datetime(1999, 1, 1, tzinfo=timezone.utc))
        self.assertLessEqual(source.windows[0][1] - source.windows[0][0], timedelta(days=120))
        self.assertEqual(cursor["mode"], "nvd-backfill")
        self.assertEqual(cursor["start_index"], 0)
        self.assertEqual(cursor["start"], "1999-05-01T00:00:00Z")

    def test_nvd_historical_pagination_preserves_backfill_mode(self):
        source = PaginatedNVD()
        self.sources["nvd"] = source
        self.repo.request_sync(("nvd",))
        self.service.sync_due_sources()
        cursor = json.loads(self.repo.source_sync_states(("nvd",))["nvd"]["cursor"])
        self.assertEqual(cursor["mode"], "nvd-backfill")
        self.assertEqual(cursor["start"], "1999-01-01T00:00:00Z")
        self.assertEqual(cursor["start_index"], 1)

    def test_nvd_backfill_runs_modified_catchup_before_live_watermark(self):
        class CatchupNVD(FakeSource):
            def __init__(self):
                super().__init__("nvd")
                self.published_calls = []
                self.modified_calls = []
            def fetch_published_page(self, start, end, *, start_index, api_key=None):
                self.published_calls.append((start, end, start_index))
                return [], 0
            def fetch_modified_page(self, start, end, *, start_index, api_key=None):
                self.modified_calls.append((start, end, start_index))
                cve_id = "CVE-2026-12001" if start_index == 0 else "CVE-2026-12002"
                return [(Vulnerability(cve_id), {"summary": "NVD catch-up"})], 2

        source = CatchupNVD()
        self.sources["nvd"] = source
        catchup_start = self.now - timedelta(days=3)
        last_end = self.now - timedelta(minutes=30)
        self.repo.save_source_sync_cursor("nvd", json.dumps({
            "mode": "nvd-backfill", "start": (last_end - timedelta(days=120)).isoformat(),
            "end": last_end.isoformat(), "start_index": 0,
            "catchup_start": catchup_start.isoformat()}))
        self.repo.request_sync(("nvd",))
        self.assertEqual(self.service.sync_due_sources()["nvd"]["status"], "healthy")
        cursor = json.loads(self.repo.source_sync_states(("nvd",))["nvd"]["cursor"])
        self.assertEqual(cursor["mode"], "nvd-catchup")
        self.assertEqual(cursor["start"], catchup_start.isoformat().replace("+00:00", "Z"))
        self.assertEqual(len(source.published_calls), 1)

        self.now += timedelta(minutes=5)
        self.assertEqual(self.service.sync_due_sources()["nvd"]["status"], "healthy")
        cursor = json.loads(self.repo.source_sync_states(("nvd",))["nvd"]["cursor"])
        self.assertEqual((cursor["mode"], cursor["start_index"]), ("nvd-catchup", 1))
        self.now += timedelta(minutes=5)
        self.assertEqual(self.service.sync_due_sources()["nvd"]["status"], "healthy")
        self.assertTrue(self.repo.source_sync_states(("nvd",))["nvd"]["cursor"].startswith("nvd-live:"))
        self.assertEqual([call[2] for call in source.modified_calls], [0, 1])

    def test_nvd_empty_page_with_unread_results_fails_without_advancing_cursor(self):
        class EmptyMiddlePage(FakeSource):
            def __init__(self): super().__init__("nvd")
            def fetch_published_page(self, *_args, **_kwargs): return [], 10
        source = EmptyMiddlePage()
        self.sources["nvd"] = source
        cursor = json.dumps({"mode": "nvd-backfill", "start": "1999-01-01T00:00:00Z",
            "end": "1999-04-30T00:00:00Z", "start_index": 2})
        self.repo.save_source_sync_cursor("nvd", cursor)
        self.repo.request_sync(("nvd",))
        result = self.service.sync_due_sources()["nvd"]
        self.assertEqual((result["status"], result["error_code"]), ("failed", "nvd_pagination_no_progress"))
        self.assertEqual(self.repo.source_sync_states(("nvd",))["nvd"]["cursor"], cursor)

    def test_cve_program_record_path_uses_v5_year_bucket(self):
        self.assertTrue(record_path("CVE-2025-12345").endswith("/2025/12xxx/CVE-2025-12345.json"))

    def test_freebsd_official_advisory_parser_extracts_identity_cves_and_branch_fixes(self):
        html = """<table><tr><td>2026-12-02</td><td><a href="/security/advisories/FreeBSD-SA-26%3A104.proc.asc">FreeBSD-SA-26:104.proc</a></td></tr></table>"""
        entries = parse_advisory_index(html)
        self.assertEqual(entries[0]["advisory_id"], "FREEBSD-SA-26:104.PROC")
        self.assertEqual(entries[0]["date"], "2026-12-02")
        self.assertEqual(urlsplit(entries[0]["url"]).hostname, "www.freebsd.org")
        signed = """-----BEGIN PGP SIGNED MESSAGE-----
Hash: SHA512

FreeBSD-SA-26:104.proc                                      Security Advisory
Topic:          Use-after-free via process generation counter wraparound
Announced:      2026-12-02
Affects:        All supported versions of FreeBSD.
Corrected:      2026-12-02 19:25:59 UTC (stable/15, 15.2-STABLE)
                2026-12-02 19:27:38 UTC (releng/15.2, 15.2-RC1-p1)
CVE Name:       CVE-2026-127763

-----BEGIN PGP SIGNATURE-----
signature bytes
-----END PGP SIGNATURE-----
"""
        parsed = parse_signed_advisory(signed, entries[0]["advisory_id"])
        self.assertEqual(parsed["cve_ids"], ("CVE-2026-127763",))
        self.assertEqual([item["fixed_version"] for item in parsed["corrected"]],
                         ["15.2-STABLE", "15.2-RC1-p1"])

    def test_nginx_manufacturer_parser_extracts_cvss_absent_version_claims_without_inference(self):
        html = """<ul><li>Memory corruption in HTTP/2 flow control Advisory <a>CVE-2026-123007</a>
        Not vulnerable: 1.31.9+, 1.30.7+ Vulnerable: 1.9.5-1.31.8</li></ul>"""
        records = parse_advisories(html)
        self.assertEqual(len(records), 1)
        record = records[0]
        self.assertEqual(record["title"], "Memory corruption in HTTP/2 flow control")
        self.assertEqual(record["cve_ids"], ("CVE-2026-123007",))
        self.assertEqual([item["fixed"] for item in record["fixed"]], ["1.31.9", "1.30.7"])
        self.assertEqual(record["affected"][0]["introduced"], "1.9.5")
        self.assertEqual(record["affected"][0]["last_affected"], "1.31.8")
        self.assertIsNone(record["affected"][0]["branch"])
        self.assertIsNone(record.get("published_at"))

    def test_apache_httpd_parser_extracts_vendor_rating_and_explicit_version_range(self):
        html = """<h1>Fixed in Apache HTTP Server 2.4.71</h1>
        <dt><h3 id="CVE-2026-119618"><a>CVE-2026-119618</a> (critical): mod_http2 RCE</h3></dt>
        <p>RCE in HTTP/2.</p><table><tr><td>Affects</td><td>2.4.55 through 2.4.70</td></tr></table>"""
        rows = parse_apache_advisories(html)
        self.assertEqual(len(rows), 1)
        self.assertEqual(rows[0]["cve_ids"], ("CVE-2026-119618",))
        self.assertEqual(rows[0]["severity"], "critical")
        self.assertEqual(rows[0]["affected"][0]["introduced"], "2.4.55")
        self.assertEqual(rows[0]["fixed"][0]["fixed"], "2.4.71")
        self.assertIsNone(rows[0]["published_at"])

    def test_apache_httpd_json_parses_legacy_and_cve5_records_and_skips_unpublished(self):
        legacy = {"CVE_data_meta": {"ID": "CVE-2026-12001", "STATE": "PUBLIC",
                "TITLE": "Apache legacy issue", "DATE_PUBLIC": "2026-05-01"},
            "description": {"description_data": [{"lang": "eng", "value": "Legacy summary."}]},
            "impact": [{"other": "critical"}],
            "timeline": [{"time": "2026-05-02", "value": "2.4.71 released"}],
            "affects": {"vendor": {"vendor_data": [{"vendor_name": "Apache Software Foundation",
                "product": {"product_data": [{"product_name": "Apache HTTP Server", "version": {
                    "version_data": [{"version_name": "2.4", "version_affected": "=", "version_value": "2.4.70"},
                                     {"version_name": "2.4", "version_affected": "?=", "version_value": "2.4.69"}]}}]}}]}}}
        modern = {"cveMetadata": {"cveId": "CVE-2026-12002", "state": "PUBLISHED",
                "datePublished": "2026-05-03T12:00:00Z", "dateUpdated": "2026-05-04T12:00:00Z"},
            "containers": {"cna": {"title": "Apache CVE 5 issue",
                "descriptions": [{"lang": "en", "value": "Modern summary."}],
                "metrics": [{"other": {"content": {"text": "important"}}}],
                "affected": [{"vendor": "Apache Software Foundation", "product": "Apache HTTP Server",
                    "versions": [{"version": "2.4.55", "lessThanOrEqual": "2.4.70",
                                  "status": "affected", "versionType": "semver"}]}],
                "timeline": [{"value": "fixed in 2.4.x by abc"}, {"value": "2.4.71 released"}]}}}
        review = {**legacy, "CVE_data_meta": {**legacy["CVE_data_meta"],
            "ID": "CVE-2026-12003", "STATE": "REVIEW"}}
        exact_version = {**modern, "cveMetadata": {**modern["cveMetadata"],
            "cveId": "CVE-2026-12007"}, "containers": {"cna": {
                **modern["containers"]["cna"], "affected": [{
                    "vendor": "Apache Software Foundation", "product": "Apache HTTP Server",
                    "versions": [{"version": "2.4.61", "status": "affected"}]}],
                "timeline": [{"value": "2.4.71 released"}]}}}
        rows = parse_vulnerabilities_json([legacy, modern, review, exact_version])
        self.assertEqual([row["external_key"] for row in rows], [
            "CVE-2026-12001", "CVE-2026-12002", "CVE-2026-12003", "CVE-2026-12007"])
        self.assertEqual(rows[0]["published_at"], "2026-05-01")
        self.assertEqual(rows[0]["severity"], "critical")
        self.assertEqual(len(rows[0]["affected"]), 1)  # Unknown ?= semantics stay raw-only.
        self.assertEqual(rows[0]["affected"][0]["last_affected"], "2.4.70")
        self.assertEqual(rows[0]["fixed"], [{"branch": "2.4", "fixed": "2.4.71"}])
        self.assertEqual(rows[1]["published_at"], "2026-05-03")
        self.assertEqual(rows[1]["severity"], "important")
        self.assertEqual(rows[1]["affected"][0]["introduced"], "2.4.55")
        self.assertEqual(rows[1]["affected"][0]["last_affected"], "2.4.70")
        self.assertEqual(rows[1]["fixed"][0]["fixed"], "2.4.71")
        self.assertEqual((rows[2]["source_status"], rows[2]["cve_ids"],
            rows[2]["affected"]), ("unpublished", (), []))
        self.assertEqual(rows[3]["affected"][0]["last_affected"], "2.4.61")
        self.assertEqual(rows[3]["fixed"], [])
        exclusive_fix = dict(modern)
        exclusive_fix["cveMetadata"] = {**modern["cveMetadata"], "cveId": "CVE-2026-12006"}
        exclusive_fix["containers"] = {"cna": {**modern["containers"]["cna"],
            "affected": [{"vendor": "Apache Software Foundation", "product": "Apache HTTP Server",
                "versions": [{"version": "2.4.55", "lessThan": "2.4.71",
                    "status": "affected", "versionType": "semver"}]}],
            "timeline": [{"value": "2.4.71 released"}]}}
        self.assertEqual(parse_vulnerabilities_json([exclusive_fix])[0]["fixed"],
            [{"branch": "2.4", "fixed": "2.4.71"}])
        future_fix = dict(modern)
        future_fix["cveMetadata"] = {**modern["cveMetadata"], "cveId": "CVE-2026-12004"}
        future_fix["containers"] = {"cna": {**modern["containers"]["cna"],
            "timeline": [{"value": "2.4.69 released"}]}}
        self.assertEqual(parse_vulnerabilities_json([future_fix])[0]["fixed"], [])
        ambiguous_range = dict(modern)
        ambiguous_range["cveMetadata"] = {**modern["cveMetadata"], "cveId": "CVE-2026-12005"}
        ambiguous_range["containers"] = {"cna": {**modern["containers"]["cna"],
            "affected": [{"vendor": "Apache Software Foundation", "product": "Apache HTTP Server",
                "versions": [{"version": "2.4.55", "lessThan": "2.4.70",
                    "lessThanOrEqual": "2.4.69", "status": "affected", "versionType": "semver"}]}]}}
        self.assertEqual(parse_vulnerabilities_json([ambiguous_range])[0]["affected"], [])

    def test_github_official_advisory_pages_extract_identity_versions_and_pagination(self):
        from types import SimpleNamespace
        listing = b'''<a href="/opnsense/core/security/advisories/GHSA-jc2q-xwmc-r3wh">DOM XSS</a>
        <relative-time datetime="2026-12-08T12:08:00Z">Dec 8</relative-time>
        <span title="Severity: moderate">Moderate</span>
        <a rel="next" href="/opnsense/core/security/advisories?page=2">Next</a>'''
        detail = b'''<h1>DOM XSS in firewall live log</h1>
        <a href="/opnsense/core/security/advisories/GHSA-JC2Q-XWMC-R3WH">GHSA</a>
        <h3>CVE ID</h3><div>CVE-2025-12345</div>
        <relative-time datetime="2026-12-08T12:08:00Z"></relative-time>
        <span title="Severity: moderate">Moderate</span>
        <h2 class="text-small">Affected versions</h2><div class="f4">&lt;= 26.7.10</div>
        <h2 class="text-small">Patched versions</h2><div class="f4">26.7.11, 26.4.1p1</div>
        <div class="markdown-body comment-body p-0"><h3>Summary</h3><p>Official advisory description.</p></div>'''

        class HTTP:
            def get(self, _source, url, **_kwargs):
                body = listing if "?page=" in url or url.endswith("advisories?page=1") else detail
                return SimpleNamespace(status=200, headers={}, body=body, url=url)

        source = GitHubRepositoryAdvisorySource("opnsense", http=HTTP())
        rows, next_page = source.fetch_listing(1)
        self.assertEqual(next_page, 2)
        self.assertEqual(rows[0]["id"], "GHSA-JC2Q-XWMC-R3WH")
        self.assertEqual(rows[0]["severity"], "moderate")
        record = source.fetch_advisory(rows[0]["id"])
        self.assertEqual(record["cve_ids"], ("CVE-2025-12345",))
        self.assertEqual(record["affected_text"], "<= 26.7.10")
        self.assertEqual({item["fixed"] for item in record["fixed"]}, {"26.7.11", "26.4.1p1"})
        self.assertEqual(record["summary"], "Summary Official advisory description.")

    def test_php_source_is_scoped_to_official_upstream_repository(self):
        source = GitHubRepositoryAdvisorySource("php")
        self.assertEqual(source.listing_url(1),
                         "https://github.com/php/php-src/security/advisories?page=1")
        self.assertEqual(source.catalog_product_id, "php")

    def test_mariadb_source_is_scoped_to_official_upstream_repository(self):
        source = GitHubRepositoryAdvisorySource("mariadb")
        self.assertEqual(source.listing_url(1),
                         "https://github.com/MariaDB/server/security/advisories?page=1")
        self.assertEqual(source.catalog_product_id, "mariadb")

    def test_proxmox_thread_parser_keeps_psa_identity_cve_packages_and_explicit_fixes(self):
        html = """<a href="/threads/topic.1/page-2">2</a><a href="/threads/topic.1/page-3">3</a>
        <a href="/threads/topic.1/page-6">6</a>
        <article class="message-body"><div>Subject: PSA-2026-00116-1: incomplete privilege checks</div>
        <div>PSA-2026-00116-1</div>
        <p>Advisory date: 2026-11-27</p><p>Packages: pve-access-control</p>
        <p>For Proxmox VE, update CVE-2026-123456.</p>
        <p>Fixed in: - libpve-access-control >= 9.2.1</p></article>
        <article class="message-body"><p>PSA-2026-00117-1</p><p>Packages: proxmox-backup-manager, pmg-api</p>
        <p>CVE-2026-234567</p><p>Fixed in: proxmox-backup-manager >= 4.1.2</p>
        <p>This does mention Proxmox VE, but it contains no PVE packages.</p></article>
        <article class="message-body"><p>Subject: PSA-2026-00118-1: package issue</p>
        <p>Packages: pve-manager</p><p>CVE-2026-345678, CVE-2026-456789</p>
        <p>Fixed in: - pve-manager >= 9.2.3</p></article>
        <article class="message-body"><p>PSA-2026-00119-1</p><p>Packages: rrdcached</p>
        <p>Fixed in: - rrdcached >= 1.7.2-4.2+pve5</p></article>
        <article class="message-body"><p>PSA-2026-00120-1</p><p>Packages: rrdcached</p>
        <p>Fixed in: - rrdcached >= 1.7.2-4.2</p><p>Proxmox VE is mentioned in related context.</p></article>"""
        rows, next_page = parse_thread_page(html, 1)
        self.assertEqual(next_page, 2)
        self.assertEqual(rows[0]["external_key"], "PSA-2026-00116")
        self.assertEqual(rows[0]["title"], "incomplete privilege checks")
        self.assertEqual(rows[0]["published_at"], "2026-11-27")
        self.assertEqual(rows[0]["cve_ids"], ("CVE-2026-123456",))
        self.assertEqual(rows[0]["fixed"], [{"package": "libpve-access-control", "fixed": "9.2.1"}])
        self.assertTrue(rows[0]["product_match"])
        self.assertFalse(rows[1]["product_match"])
        self.assertEqual(rows[2]["cve_ids"], ("CVE-2026-345678", "CVE-2026-456789"))
        self.assertEqual(len(rows[2]["fixed"]), 1)
        self.assertTrue(rows[3]["product_match"])
        self.assertEqual(rows[3]["fixed"], [{"package": "rrdcached", "fixed": "1.7.2-4.2+pve5"}])
        self.assertFalse(rows[4]["product_match"])

    def test_proxmox_source_uses_official_thread_pagination_route(self):
        self.assertEqual(ProxmoxAdvisorySource.page_url(1),
            "https://forum.proxmox.com/threads/proxmox-virtual-environment-security-advisories.149331/")
        self.assertTrue(ProxmoxAdvisorySource.page_url(6).endswith("page-6"))


    def test_linux_cna_requires_explicit_linux_provider_and_product(self):
        record = {"cveMetadata": {"cveId": "CVE-2026-139281",
                                   "datePublished": "2026-11-30T00:00:00Z"},
            "containers": {"cna": {"providerMetadata": {"shortName": "Linux"},
                "title": "netfilter security fix", "descriptions": [{"lang": "en", "value": "Kernel issue."}],
                "affected": [{"vendor": "Linux", "product": "Linux",
                    "repo": "https://git.kernel.org/pub/scm/linux/kernel/git/stable/linux.git",
                    "versions": [{"version": "9fb9cbb1082d6b31fb45aa1a14432449a0df6cf1",
                        "lessThan": "c540c1de02e9bc08a9880cee39a4757ef23365c9",
                        "status": "affected", "versionType": "git"}]}]}}}
        details = linux_kernel_cna_details(record)
        self.assertEqual(details["cve_id"], "CVE-2026-139281")
        self.assertEqual(details["affected"][0]["versions"][0]["versionType"], "git")
        self.assertIsNone(linux_kernel_cna_details({**record, "containers": {"cna": {
            **record["containers"]["cna"], "providerMetadata": {"shortName": "Red Hat"}}}}))

    def test_mariadb_advisory_keeps_each_explicit_release_fix_branch(self):
        from types import SimpleNamespace
        detail = b'''<h1>MariaDB server issue</h1><a href="/MariaDB/server/security/advisories/GHSA-M5GF-432R-G5JW">GHSA</a>
        <h3>CVE ID</h3><div>CVE-2026-107814</div>
        <relative-time datetime="2026-09-21T17:34:15Z"></relative-time>
        <span title="Severity: high">High</span>
        <h2>Affected versions</h2><div>10.6.1-10.6.27, 10.11.1-10.11.18, 11.4.1-11.4.12</div>
        <h2>Patched versions</h2><div>10.6.28, 10.11.19, 11.4.13</div>
        <div class="markdown-body comment-body"><p>MariaDB issue summary.</p></div>'''
        class HTTP:
            def get(self, _source, url, **_kwargs):
                return SimpleNamespace(status=200, headers={}, body=detail, url=url)
        record = GitHubRepositoryAdvisorySource("mariadb", http=HTTP()).fetch_advisory(
            "GHSA-M5GF-432R-G5JW")
        self.assertEqual(record["cve_ids"], ("CVE-2026-107814",))
        self.assertEqual({(item["branch"], item["fixed"]) for item in record["fixed"]},
                         {("10.6", "10.6.28"), ("10.11", "10.11.19"),
                          ("11.4", "11.4.13")})

    def test_php_detail_without_patched_version_does_not_infer_a_fix(self):
        from types import SimpleNamespace
        listing = b'<a href="/php/php-src/security/advisories/GHSA-jm4m-qfqx-967m">PHP advisory</a>'
        detail = b'''<h1>PHP-FPM issue</h1><a href="/php/php-src/security/advisories/GHSA-JM4M-QFQX-967M">GHSA</a>
        <h3>CVE ID</h3><div>CVE-2026-129291</div>
        <relative-time datetime="2026-11-19T14:05:55Z"></relative-time>
        <span title="Severity: high">High</span><h2>Affected versions</h2><div>&gt;= 8.1.20, &lt;= 8.1.34</div>
        <div class="markdown-body comment-body"><p>Official PHP detail.</p></div>'''
        class HTTP:
            def get(self, _source, url, **_kwargs):
                body = listing if "?page=" in url else detail
                return SimpleNamespace(status=200, headers={}, body=body, url=url)
        source = GitHubRepositoryAdvisorySource("php", http=HTTP())
        record = source.fetch_advisory("GHSA-JM4M-QFQX-967M")
        self.assertEqual(record["cve_ids"], ("CVE-2026-129291",))
        self.assertEqual(record["severity"], "high")
        self.assertEqual(record["affected_text"], ">= 8.1.20, <= 8.1.34")
        self.assertEqual(record["fixed"], [])

    def test_openssl_ledger_parser_preserves_published_date_severity_and_exclusive_fix(self):
        html = """<h2 id="2026">2026</h2><a href="#CVE-2026-120665"><h3 id="CVE-2026-120665">CVE-2026-120665</h3></a>
        <div><span class="font-semibold">Severity</span></div><div>Moderate</div>
        <div><span class="font-semibold">Published at</span></div><div>1 December 2026</div>
        <div><span class="font-semibold">Title</span></div><div>ECH verification bypass</div>
        <div><span class="font-semibold">Affected</span></div><div><ul><li>from 4.1.0 before 4.1.1</li></ul></div>
        <p>Issue summary: source statement.</p><p>Description: details.</p>
        <a href="#CVE-2026-120666"><h3 id="CVE-2026-120666">CVE-2026-120666</h3></a>
        <div><span class="font-semibold">Severity</span></div><div>Low</div>
        <div><span class="font-semibold">Published at</span></div><div>1 December 2026</div>
        <div><span class="font-semibold">Title</span></div><div>Another issue</div>
        <div><span class="font-semibold">Affected</span></div><div><ul><li>not affected in the FIPS module</li></ul></div>"""
        records = parse_vulnerabilities(html)
        self.assertEqual(len(records), 2)
        self.assertEqual(records[0]["published_at"], "2026-12-01")
        self.assertEqual(records[0]["severity"], "moderate")
        self.assertEqual(records[0]["affected"][0]["introduced"], "4.1.0")
        self.assertEqual(records[0]["affected"][0]["end_excluding"], "4.1.1")
        self.assertIn("Issue summary: source statement.", records[0]["summary"])
        self.assertEqual(records[1]["affected"], [])

    def test_cve_program_delta_log_streams_ids_after_watermark(self):
        payload = json.dumps([
            {"fetchTime": "2026-12-09T00:02:00Z", "new": [
                {"cveId": "CVE-2025-12345", "dateUpdated": "2026-12-09T00:01:00Z"}],
             "updated": [], "error": []},
            {"fetchTime": "2026-12-08T23:59:00Z", "new": [], "updated": [
                {"cveId": "CVE-2025-12346", "dateUpdated": "2026-12-08T23:58:00Z"}], "error": []},
        ], separators=(",", ":")).encode()

        class Response(BytesIO):
            def read(self, size=-1):
                return super().read(min(size, 5))

        class HTTP:
            @contextmanager
            def open_json_object(self, source_id, _url, **kwargs):
                yield JSONObjectStream(Response(payload), source_id=source_id,
                                       max_bytes=100_000, max_item_bytes=10_000)

        source = CVEProgramSource(http=HTTP())
        changes = list(source.iter_delta_changes(after_time="2026-12-08T23:59:00Z"))
        self.assertEqual(changes, [("CVE-2025-12345", "2026-12-09T00:01:00Z")])
        self.assertEqual(source.latest_delta_time, "2026-12-09T00:02:00Z")

    def test_cve_program_enrichment_rotates_after_all_records_are_seen(self):
        class EnrichmentSource(FakeSource):
            def __init__(self):
                super().__init__("cve-program")
                self.requested = []
                self.changes = []

            def iter_delta_changes(self, *, after_time=None):
                self.latest_delta_time = max([after_time or ""] + [item[1] for item in self.changes])
                return iter((item for item in self.changes
                             if after_time is None or item[1] > after_time))

            def fetch(self, cve_id):
                self.requested.append(cve_id)
                vuln = Vulnerability(cve_id, source_modified_at="2026-12-09T00:00:00Z")
                return vuln, {"cveMetadata": {"cveId": cve_id}}, {"summary": "fixture"}, "https://raw.githubusercontent.com/CVEProject/cvelistV5/main/test.json"

        source = EnrichmentSource()
        self.sources["cve-program"] = source
        for n in range(10):
            cve_id = f"CVE-2025-{12345+n}"
            self.repo.upsert_vulnerability(Vulnerability(cve_id), source_id="nvd",
                                           source_key=cve_id, raw={}, normalized={})
            source.changes.append((cve_id, "2026-12-09T00:00:00Z"))
        self.repo.request_sync(("cve-program",))
        first = self.service.sync_due_sources()["cve-program"]
        self.assertEqual(first["records_seen"], 18)  # 10 delta entries plus 8 CVE detail records.
        self.now += timedelta(minutes=1)
        second = self.service.sync_due_sources()["cve-program"]
        self.assertEqual(second["records_seen"], 2)
        self.now += timedelta(minutes=1)
        self.repo.request_sync(("cve-program",))
        third = self.service.sync_due_sources()["cve-program"]
        self.assertEqual(third["records_seen"], 0)
        new_id = "CVE-2025-12355"
        self.repo.upsert_vulnerability(Vulnerability(new_id), source_id="nvd",
                                       source_key=new_id, raw={}, normalized={})
        source.changes.append((new_id, "2026-12-09T00:02:00Z"))
        self.repo.request_sync(("cve-program",))
        self.now += timedelta(minutes=1)
        fourth = self.service.sync_due_sources()["cve-program"]
        self.assertEqual(fourth["records_seen"], 2)  # One delta entry and its CVE detail.
        self.assertEqual(source.requested[-1], new_id)

    def test_cve_program_missing_record_is_checkpointed_and_does_not_repeat(self):
        source = MissingCVEProgram()
        self.sources["cve-program"] = source
        for value in ("CVE-2025-12345", "CVE-2025-12346"):
            self.repo.upsert_vulnerability(Vulnerability(value), source_id="nvd",
                                           source_key=value, raw={}, normalized={})
        source.latest_delta_time = "2026-12-09T00:01:00Z"
        changes = (("CVE-2025-12345", "2026-12-09T00:00:00Z"),
                   ("CVE-2025-12346", "2026-12-09T00:01:00Z"))
        source.iter_delta_changes = lambda *, after_time=None: iter(
            item for item in changes if after_time is None or item[1] > after_time)
        self.repo.request_sync(("cve-program",))
        self.service.sync_due_sources()
        state = self.repo.source_sync_states(("cve-program",))["cve-program"]
        self.assertEqual(state["cursor"], "cve-delta-idle:2026-12-09T00:01:00Z")
        self.assertIsNone(state["force_requested_at"])
        self.now += timedelta(minutes=1)
        self.service.sync_due_sources()
        self.assertEqual(source.requested, ["CVE-2025-12345", "CVE-2025-12346"])

    def test_manual_sync_request_survives_partial_page_checkpoint(self):
        nvd = PaginatedNVD()
        self.sources["nvd"] = nvd
        self.repo.request_sync(("nvd",))
        self.service.sync_due_sources()
        state = self.repo.source_sync_states(("nvd",))["nvd"]
        self.assertTrue(state["force_requested_at"])
        self.assertEqual(json.loads(state["cursor"])["start_index"], 1)
        self.now += timedelta(minutes=1)
        self.service.sync_due_sources()
        state = self.repo.source_sync_states(("nvd",))["nvd"]
        self.assertTrue(state["force_requested_at"])
        self.assertEqual(json.loads(state["cursor"])["mode"], "nvd-backfill")
        self.assertEqual(json.loads(state["cursor"])["start_index"], 0)

    def test_kev_large_catalog_is_resumed_after_record_limit(self):
        class LimitedKEV(PaginatedKEV):
            def __init__(self):
                super().__init__()
                self.entries = []

            def fetch(self):
                self.calls += 1
                return {"catalog_version": "kev-v1", "entries": self.entries}

        source = LimitedKEV()
        self.sources["cisa-kev"] = source
        self.repo.record_source_result("cisa-kev", status="healthy", duration_ms=1,
                                       cursor="kev:kev-v1:10000", continue_requested=True,
                                       finished_at=self.now.isoformat().replace("+00:00", "Z"))
        self.service._sync_cisa_kev = lambda _now: (0, 0, "kev:kev-v1:10000")
        self.repo.request_sync(("cisa-kev",))
        self.service.sync_due_sources()
        state = self.repo.source_sync_states(("cisa-kev",))["cisa-kev"]
        self.assertEqual(state["cursor"], "kev:kev-v1:10000")
        self.assertTrue(state["force_requested_at"])
        self.now += timedelta(minutes=1)
        self.service._sync_cisa_kev = lambda _now: (0, 0, "kev-v1")
        self.service.sync_due_sources()
        state = self.repo.source_sync_states(("cisa-kev",))["cisa-kev"]
        self.assertEqual(state["cursor"], "kev-v1")
        self.assertIsNone(state["force_requested_at"])

    def test_epss_cursor_advances_across_catalog_instead_of_repeating_first_page(self):
        class EPSSSource(FakeSource):
            def __init__(self):
                super().__init__("first-epss")
                self.requested = []

            def fetch_batch(self, ids):
                self.requested.extend(ids)
                return [{"cve_id": cve, "score": 0.1, "percentile": 0.5,
                         "score_date": "2026-12-09", "raw": {"cve": cve}}
                        for cve in ids]

        source = EPSSSource()
        self.sources["first-epss"] = source
        for n in range(201):
            cve_id = f"CVE-2025-{10000+n}"
            self.repo.upsert_vulnerability(Vulnerability(cve_id), source_id="nvd",
                                           source_key=cve_id, raw={}, normalized={})
        self.repo.request_sync(("first-epss",))
        first = self.service.sync_due_sources()["first-epss"]
        self.assertEqual(first["records_seen"], 200)
        self.now += timedelta(minutes=1)
        second = self.service.sync_due_sources()["first-epss"]
        self.assertEqual(second["records_seen"], 1)
        self.assertEqual(len(set(source.requested)), 201)

    def test_debian_stream_parses_bounded_top_level_records_and_ignores_untracked_packages(self):
        payload = json.dumps({
            "openssl": {"CVE-2025-12345": {"description": "fixture", "releases": {
                "bookworm": {"status": "resolved", "fixed_version": "3.0.17-1"}}}},
            "untracked": {"CVE-2025-12346": {"description": "fixture", "releases": {}}},
        }, separators=(",", ":")).encode()

        class TinyResponse(BytesIO):
            def __init__(self):
                super().__init__(payload)
                self.headers = {"Last-Modified": "Wed, 09 Dec 2026 10:28:16 GMT"}

            def geturl(self):
                return "https://security-tracker.debian.org/tracker/data/json"

            def read(self, size=-1):
                return super().read(min(size, 7))

        class FakeHTTP:
            @contextmanager
            def open_json_object(self, _source, _url, **_kwargs):
                response = TinyResponse()
                yield JSONObjectStream(response, source_id="debian", max_bytes=100_000,
                                       max_item_bytes=10_000)

        source = DebianSecurityTrackerSource(http=FakeHTTP())
        records = source.iter_tracked_package_records(["openssl"],
                                                       last_modified="Tue, 08 Dec 2026 00:00:00 GMT")
        self.assertEqual([(cve, package) for cve, package, *_ in records],
                         [("CVE-2025-12345", "openssl")])
        self.assertEqual(records.last_modified, "Wed, 09 Dec 2026 10:28:16 GMT")

    def test_debian_dsa_dla_lists_parse_exact_packages_cves_dates_and_fixes(self):
        dsa = """[09 Dec 2026] DSA-6694-1 pgbouncer - security update
{CVE-2026-12345}
[trixie] - pgbouncer 1.24.1-1+deb13u3

[08 Dec 2026] DSA-6693-1 openssl - security update
{CVE-2026-12346 CVE-2026-12347}
[bookworm] - openssl 3.0.17-1~deb12u3
[trixie] - openssl 3.5.4-1~deb13u1
"""
        records = parse_advisory_list(dsa, "DSA", {"openssl"})
        self.assertEqual(len(records), 1)
        self.assertEqual(records[0]["advisory_id"], "DSA-6693")
        self.assertEqual(records[0]["revision"], 1)
        self.assertEqual(records[0]["published_at"], "2026-12-08")
        self.assertEqual(records[0]["cve_ids"], ("CVE-2026-12346", "CVE-2026-12347"))
        self.assertEqual(records[0]["fixed"], [
            {"release": "bookworm", "package": "openssl", "fixed": "3.0.17-1~deb12u3"},
            {"release": "trixie", "package": "openssl", "fixed": "3.5.4-1~deb13u1"}])
        dla = """[08 Dec 2026] DLA-4976-1 util-linux - security update
{CVE-2026-98765}
[bookworm] - util-linux 2.38.1-5+deb12u4
"""
        self.assertEqual(parse_advisory_list(dla, "DLA", {"util-linux"})[0]["fixed"][0]["release"],
                         "bookworm")

    def test_debian_advisory_revisions_keep_stable_identity_and_newest_scope(self):
        payload = """[09 Dec 2026] DSA-6694-1 openssl - initial security update
{CVE-2026-12345}
[trixie] - openssl 3.0.17-1

[10 Dec 2026] DSA-6694-2 openssl - revised security update
{CVE-2026-12345 CVE-2026-12346}
[trixie] - openssl 3.0.17-2

[11 Dec 2026] DSA-6695-1 openssl - security update
{CVE-2026-12347}
[trixie] - openssl 3.0.17-3

[12 Dec 2026] DSA-6695-2 unrelated - corrected package scope
{CVE-2026-12347}
[trixie] - unrelated 1.0
"""
        records = parse_advisory_list(payload, "DSA", {"openssl"})
        self.assertEqual([item["advisory_id"] for item in records], ["DSA-6694"])
        self.assertEqual(records[0]["revision"], 2)
        self.assertEqual(records[0]["source_reference"], "DSA-6694-2")
        self.assertEqual(records[0]["cve_ids"], ("CVE-2026-12345", "CVE-2026-12346"))
        scoped = parse_advisory_list(payload, "DSA", {"openssl"}, {"DSA-6695"})
        self.assertEqual({item["advisory_id"] for item in scoped}, {"DSA-6694", "DSA-6695"})
        self.assertEqual(next(item for item in scoped if item["advisory_id"] == "DSA-6695")["package"],
                         "unrelated")

    def test_debian_dsa_rejects_kind_mismatch_and_invalid_header_date(self):
        with self.assertRaisesRegex(ValueError, "debian_advisory_kind_invalid"):
            parse_advisory_list("[09 Dec 2026] DLA-4976-1 openssl - update\n", "DSA", {"openssl"})
        with self.assertRaisesRegex(ValueError, "debian_advisory_header_invalid"):
            parse_advisory_list("[99 Dec 2026] DSA-6694-1 openssl - update\n", "DSA", {"openssl"})

    def test_debian_advisory_backfill_uses_durable_eight_item_batches(self):
        class Source:
            def __init__(self):
                self.calls = 0
                self.rows = [{"advisory_id": f"DSA-{6690+i}-1", "title": "security update",
                    "package": "openssl", "published_at": "2026-12-08",
                    "cve_ids": (f"CVE-2026-{12345+i}",),
                    "fixed": [{"release": "trixie", "package": "openssl", "fixed": f"3.0.{i+1}"}]}
                    for i in range(9)]

            def fetch(self, _source_id, _packages, **_kwargs):
                self.calls += 1
                return self.rows, "etag-v1", None

        source = Source()
        self.sources["debian-dsa"] = source
        first = self.service._run_source("debian-dsa", self.now)
        self.assertEqual(first["status"], "healthy")
        self.assertEqual(first["records_seen"], 8)
        self.assertEqual(self.repo.source_import_queue_count("debian-dsa"), 1)
        second = self.service._run_source("debian-dsa", self.now + timedelta(minutes=5))
        self.assertEqual(second["records_seen"], 1)
        self.assertEqual(self.repo.source_import_queue_count("debian-dsa"), 0)
        self.assertEqual(source.calls, 1)
        state = json.loads(self.repo.source_sync_states(("debian-dsa",))["debian-dsa"]["cursor"])
        self.assertEqual(state["mode"], "complete")

    def test_debian_advisory_processing_failure_replays_staged_item_without_refetch(self):
        class Source:
            calls = 0
            row = {"advisory_id": "DLA-4976-1", "title": "security update",
                "package": "openssl", "published_at": "2026-12-08",
                "cve_ids": ("CVE-2026-98765",),
                "fixed": [{"release": "bookworm", "package": "openssl", "fixed": "3.0.17-1"}]}

            def fetch(self, _source_id, _packages, **_kwargs):
                self.calls += 1
                return [self.row], "etag-v1", None

        source = Source()
        self.sources["debian-dla"] = source
        original = self.repo.complete_source_import_queue_item
        failed_once = False

        def interrupt(*args):
            nonlocal failed_once
            if not failed_once:
                failed_once = True
                raise RuntimeError("synthetic interruption")
            return original(*args)

        self.repo.complete_source_import_queue_item = interrupt
        first = self.service._run_source("debian-dla", self.now)
        self.assertEqual(first["status"], "failed")
        self.assertEqual(self.repo.source_import_queue_count("debian-dla"), 1)
        self.repo.complete_source_import_queue_item = original
        second = self.service._run_source("debian-dla", self.now + timedelta(minutes=15))
        self.assertEqual(second["status"], "healthy")
        self.assertEqual(source.calls, 1)
        self.assertEqual(self.repo.source_import_queue_count("debian-dla"), 0)
        db = self.repo.store.connect()
        try:
            row = db.execute("SELECT cve_id FROM advisory_vulnerabilities av JOIN security_advisories a USING(advisory_id) WHERE a.external_key='DLA-4976-1'").fetchone()
        finally:
            db.close()
        self.assertEqual(row[0], "CVE-2026-98765")

    def test_debian_advisory_revision_preserves_internal_identity_and_personal_state(self):
        class Source:
            revision = 1

            def fetch(self, _source_id, _packages, **_kwargs):
                row = {"advisory_id": "DSA-6694", "revision": self.revision,
                    "source_reference": f"DSA-6694-{self.revision}",
                    "title": "security update",
                    "published_at": "2026-12-08",
                    "package": "openssl" if self.revision == 1 else
                               "nginx" if self.revision == 2 else "untracked-port",
                    "cve_ids": ("CVE-2026-12345",) if self.revision == 1 else
                               ("CVE-2026-12346",) if self.revision == 2 else ("CVE-2026-12347",),
                    "fixed": [{"release": "trixie", "package": "openssl",
                               "fixed": f"3.0.17-{self.revision}"}]}
                return [row], f"etag-{self.revision}", None

        source = Source()
        self.sources["debian-dsa"] = source
        self.service._run_source("debian-dsa", self.now)
        aid = stable_advisory_id("debian-dsa", "DSA-6694")
        self.repo.save_user_state("subject-1", aid,
                                  {"is_favorite": True, "note": "reviewed"})
        source.revision = 2
        self.service._run_source("debian-dsa", self.now + timedelta(minutes=15))
        db = self.repo.store.connect()
        try:
            count = db.execute("SELECT COUNT(*) FROM security_advisories WHERE source_id='debian-dsa' AND external_key='DSA-6694'").fetchone()[0]
            linked_cves = db.execute("SELECT cve_id FROM advisory_vulnerabilities WHERE advisory_id=?", (aid,)).fetchall()
            products = db.execute("SELECT product_id FROM advisory_products WHERE advisory_id=? AND source_id='debian-dsa'", (aid,)).fetchall()
            state = db.execute("SELECT is_favorite,note FROM user_advisory_state WHERE subject_id='subject-1' AND advisory_id=?", (aid,)).fetchone()
        finally:
            db.close()
        self.assertEqual(count, 1)
        self.assertEqual([row[0] for row in linked_cves], ["CVE-2026-12346"])
        self.assertEqual([row[0] for row in products], ["nginx"])
        self.assertEqual(tuple(state), (1, "reviewed"))
        source.revision = 3
        self.service._run_source("debian-dsa", self.now + timedelta(minutes=30))
        db = self.repo.store.connect()
        try:
            products = db.execute("SELECT product_id FROM advisory_products WHERE advisory_id=? AND source_id='debian-dsa'", (aid,)).fetchall()
            claims = db.execute("SELECT status FROM affected_versions WHERE source_id='debian-dsa' AND source_key LIKE 'DSA-6694:%' AND product_id='nginx' ORDER BY assertion_id DESC LIMIT 1").fetchone()
            linked_cves = db.execute("SELECT cve_id FROM advisory_vulnerabilities WHERE advisory_id=?", (aid,)).fetchall()
        finally:
            db.close()
        self.assertEqual(products, [])
        self.assertEqual(claims[0], "withdrawn")
        self.assertEqual([row[0] for row in linked_cves], ["CVE-2026-12347"])

    def test_freebsd_vuxml_parser_keeps_exact_package_ranges_without_external_entities(self):
        document = b'''<?xml version="1.0"?>
<!DOCTYPE vuxml PUBLIC "-//vuxml.org//DTD VuXML 1.1//EN" "http://www.vuxml.org/dtd/vuxml-1/vuxml-11.dtd" [
<!ENTITY vuln-2026 SYSTEM "vuln/2026.xml">
]>
<vuxml xmlns="http://www.vuxml.org/apps/vuxml-1"><vuln vid="1a69be7f-7e54-4924-aa4c-0baa8aeb38a1">
<topic>OpenSSL range</topic><affects><package><name>openssl</name><range><ge>3.0.0</ge><lt>3.0.8</lt></range></package></affects>
<description><body xmlns="http://www.w3.org/1999/xhtml"><p>Security update.</p></body></description>
<references><cvename>CVE-2026-12345</cvename><cvename>CAN-2005-0077</cvename></references><dates><discovery>2026-12-01</discovery><entry>2026-12-02</entry><modified>2026-12-03</modified></dates>
</vuln></vuxml>'''
        rows = parse_vuxml(document)
        self.assertEqual(len(rows), 1)
        self.assertEqual(rows[0]["cve_ids"], ["CVE-2026-12345"])
        self.assertEqual(rows[0]["other_vulnerability_names"], ["CAN-2005-0077"])
        self.assertEqual(rows[0]["packages"], [{"names": ["openssl"], "ranges": [[
            {"operator": "ge", "version": "3.0.0"}, {"operator": "lt", "version": "3.0.8"}]]}])
        self.assertEqual(rows[0]["summary"], "Security update.")
        hostile = document.replace(b"<vuxml xmlns=", b"<!ENTITY x SYSTEM \"file:///secret\">\n<vuxml xmlns=")
        with self.assertRaisesRegex(ValueError, "vuxml_entity_refused"):
            parse_vuxml(hostile)

        exact = document.replace(b"<ge>3.0.0</ge><lt>3.0.8</lt>", b"<eq>3.0.7</eq>")
        exact_row = parse_vuxml(exact)[0]
        self.assertEqual(exact_row["packages"][0]["ranges"], [[
            {"operator": "eq", "version": "3.0.7"}]])
        unsupported = document.replace(b"<ge>3.0.0</ge>", b"<approximately>3.0.0</approximately>")
        with self.assertRaisesRegex(ValueError, "vuxml_comparator_invalid"):
            parse_vuxml(unsupported)

    def test_freebsd_vuxml_source_uses_etag_and_accepts_empty_304(self):
        from types import SimpleNamespace

        class HTTP:
            calls = 0

            def get(self, source_id, url, **kwargs):
                self.calls += 1
                self.assert_values = (source_id, url, kwargs)
                if self.calls == 1:
                    body = b'''<?xml version="1.0"?>
<!DOCTYPE vuxml PUBLIC "-//vuxml.org//DTD VuXML 1.1//EN" "http://www.vuxml.org/dtd/vuxml-1/vuxml-11.dtd" [
<!ENTITY vuln-2026 SYSTEM "vuln/2026.xml">
]>
<vuxml xmlns="http://www.vuxml.org/apps/vuxml-1"><vuln vid="1a69be7f-7e54-4924-aa4c-0baa8aeb38a1"><topic>Sample</topic></vuln></vuxml>'''
                    return SimpleNamespace(status=200, headers={"ETag": '"sample"',
                        "Last-Modified": "Wed, 09 Dec 2026 10:00:00 GMT"}, body=body)
                self.assert_values = (kwargs["headers"]["If-None-Match"], kwargs["headers"]["If-Modified-Since"])
                return SimpleNamespace(status=304, headers={}, body=b"")

        http = HTTP()
        source = FreeBSDVuXMLSource(http=http)
        rows, etag, modified = source.fetch()
        self.assertEqual(len(rows), 1)
        self.assertEqual((etag, modified), ('"sample"', "Wed, 09 Dec 2026 10:00:00 GMT"))
        rows, etag, modified = source.fetch(etag=etag, last_modified=modified)
        self.assertIsNone(rows)
        self.assertEqual(source.last_response_bytes, 0)
        self.assertEqual(http.assert_values, ('"sample"', "Wed, 09 Dec 2026 10:00:00 GMT"))

    def test_freebsd_vuxml_sync_reconciles_cancellation_and_skips_ambiguous_cve_package_pairs(self):
        class Source:
            rows = [
                {"advisory_id": "1a69be7f-7e54-4924-aa4c-0baa8aeb38a1", "title": "OpenSSL issue",
                 "summary": "Explicit upstream range.", "cve_ids": ["CVE-2026-12345"],
                 "packages": [{"names": ["openssl"], "ranges": [[
                     {"operator": "ge", "version": "3.0.0"},
                     {"operator": "lt", "version": "3.0.8"}]]}],
                 "discovery_date": "2026-12-01", "entry_date": "2026-12-02",
                 "modified_date": None, "cancelled": False, "summary_truncated": False},
                {"advisory_id": "2a69be7f-7e54-4924-aa4c-0baa8aeb38a1", "title": "Several packages",
                 "summary": "Ambiguous cross mapping.", "cve_ids": ["CVE-2026-12346", "CVE-2026-12347"],
                 "packages": [{"names": ["foo"], "ranges": [[{"operator": "lt", "version": "2.0"}]]},
                              {"names": ["bar"], "ranges": [[{"operator": "lt", "version": "3.0"}]]}],
                 "discovery_date": None, "entry_date": "2026-12-02",
                 "modified_date": None, "cancelled": False, "summary_truncated": False},
                {"advisory_id": "3a69be7f-7e54-4924-aa4c-0baa8aeb38a1", "title": "Exact version",
                 "summary": "The issue affects exactly one package version.",
                 "cve_ids": ["CVE-2026-12348"],
                 "packages": [{"names": ["foo"], "ranges": [[
                     {"operator": "eq", "version": "3.0.7"}]]}],
                 "discovery_date": None, "entry_date": "2026-12-02",
                 "modified_date": None, "cancelled": False, "summary_truncated": False},
            ]
            generation = 1

            def fetch(self, **_kwargs):
                return self.rows, f"etag-{self.generation}", None

        source = Source()
        self.sources["freebsd-vuxml"] = source
        first = self.service._run_source("freebsd-vuxml", self.now)
        self.assertEqual(first["status"], "healthy")
        db = self.repo.store.connect()
        try:
            linked = db.execute("SELECT COUNT(*) FROM advisory_products WHERE source_id='freebsd-vuxml' AND product_id='freebsd'").fetchone()[0]
            claim_count = db.execute("SELECT COUNT(*) FROM affected_versions WHERE source_id='freebsd-vuxml'").fetchone()[0]
        finally:
            db.close()
        self.assertEqual(linked, 3)
        self.assertEqual(claim_count, 2)
        db = self.repo.store.connect()
        try:
            exact = db.execute("""SELECT version_introduced,version_last_affected
                FROM affected_versions WHERE source_id='freebsd-vuxml' AND cve_id='CVE-2026-12348'
                ORDER BY assertion_id DESC LIMIT 1""").fetchone()
        finally:
            db.close()
        self.assertEqual(tuple(exact), ("3.0.7", "3.0.7"))
        source.generation = 2
        source.rows = [dict(source.rows[0], cancelled=True), source.rows[1]]
        second = self.service._run_source("freebsd-vuxml", self.now + timedelta(minutes=15))
        self.assertEqual(second["status"], "healthy")
        db = self.repo.store.connect()
        try:
            latest = db.execute("SELECT status FROM affected_versions WHERE source_id='freebsd-vuxml' ORDER BY assertion_id DESC LIMIT 1").fetchone()
            title = db.execute("SELECT title FROM security_advisories WHERE source_id='freebsd-vuxml' AND external_key=?", (source.rows[0]["advisory_id"],)).fetchone()
            ambiguous = db.execute("SELECT COUNT(*) FROM affected_versions WHERE source_id='freebsd-vuxml' AND cve_id IN ('CVE-2026-12346','CVE-2026-12347')").fetchone()[0]
        finally:
            db.close()
        self.assertEqual(latest[0], "withdrawn")
        self.assertIn("[Cancelled]", title[0])
        self.assertEqual(ambiguous, 0)

    def test_openssh_security_page_extracts_only_explicit_claims_and_stable_identity(self):
        old = '''<ul><li><p><b>February 18, 2025</b><br>
ssh(1) in OpenSSH versions 6.8p1 to 9.9p1 (inclusive).<br>
VerifyHostKeyDNS server impersonation.<br>
A logic error in ssh(1) allowed an on-path attacker to impersonate any server.</li></ul>'''
        revised = old.replace(
            "A logic error in ssh(1) allowed an on-path attacker to impersonate any server.",
            "This vulnerability has been assigned CVE-2025-26465. This bug is corrected in OpenSSH 9.9p2.")
        old_row = parse_security_page(old)[0]
        row = parse_security_page(revised)[0]
        self.assertEqual(old_row["external_key"], row["external_key"])
        self.assertEqual(row["cve_ids"], ["CVE-2025-26465"])
        self.assertEqual(row["published_at"], "2025-02-18")
        self.assertEqual(row["affected"][0]["introduced"], "6.8p1")
        self.assertEqual(row["affected"][0]["last_affected"], "9.9p1")
        self.assertEqual(row["fixed_versions"], ["9.9p2"])
        positive = '''<ul><li><p><b>April 3, 2008</b><br>
OpenSSH 5.0 and newer are not vulnerable to CVE-2008-1483.</li></ul>'''
        with self.assertRaisesRegex(ValueError, "openssh_index_no_supported_advisories"):
            parse_security_page(positive)
        mixed = '''<ul><li><p><b>March 29, 2002</b><br>
OpenSSH 3.2.1 and newer are not vulnerable to the old advisory.<br>
Versions prior to OpenSSH 3.2.1 allow privileged access if token passing is enabled.</li></ul>'''
        prior = parse_security_page(mixed)[0]["affected"]
        self.assertEqual(len(prior), 1)
        self.assertEqual(prior[0]["end_excluding"], "3.2.1")
        through = '''<ul><li><p><b>August 11, 2015</b><br>
OpenSSH 6.7 through 6.9 assign weak permissions to TTY devices.<br>
Keyboard-interactive authentication in OpenSSH prior to 7.0 may allow circumvention of MaxAuthTries.<br>
These bugs are corrected in OpenSSH 7.0.</li></ul>'''
        scopes = parse_security_page(through)[0]["affected"]
        self.assertEqual(len(scopes), 2)
        self.assertEqual((scopes[0]["introduced"], scopes[0]["last_affected"]), ("6.7", "6.9"))
        self.assertEqual(scopes[1]["end_excluding"], "7.0")
        exact = '''<ul><li><p><b>November 6, 2000</b><br>
OpenSSH 2.3.1 was vulnerable to authentication bypass. This issue exists only in OpenSSH 2.3.1.</li></ul>'''
        exact_scope = parse_security_page(exact)[0]["affected"]
        self.assertEqual(len(exact_scope), 1)
        self.assertEqual((exact_scope[0]["introduced"], exact_scope[0]["last_affected"]), ("2.3.1", "2.3.1"))

    def test_openssh_sync_preserves_advisory_identity_and_user_state_when_cve_is_added(self):
        old_html = '''<ul><li><p><b>February 18, 2025</b><br>
ssh(1) in OpenSSH versions 6.8p1 to 9.9p1 (inclusive).<br>
VerifyHostKeyDNS server impersonation.<br>
A logic error in ssh(1) allowed an on-path attacker to impersonate any server.</li></ul>'''
        new_html = old_html.replace(
            "A logic error in ssh(1) allowed an on-path attacker to impersonate any server.",
            "This vulnerability has been assigned CVE-2025-26465. This bug is corrected in OpenSSH 9.9p2.")
        versions = [parse_security_page(old_html)[0], parse_security_page(new_html)[0]]

        class Source:
            etag = '"openssh"'
            last_modified = "Wed, 09 Dec 2026 12:00:00 GMT"
            def __init__(self): self.calls = 0
            def fetch_advisories(self, **_kwargs):
                row = versions[min(self.calls, 1)]
                self.calls += 1
                return [row]

        source = Source()
        self.sources["openssh"] = source
        first = self.service._run_source("openssh", self.now)
        db = self.repo.store.connect()
        try:
            aid = db.execute("SELECT advisory_id FROM security_advisories WHERE source_id='openssh'").fetchone()[0]
        finally:
            db.close()
        self.repo.save_user_state("subject-1", aid, {"is_favorite": True, "note": "reviewed"})
        second = self.service._run_source("openssh", self.now + timedelta(hours=24))
        self.assertEqual(first["status"], "healthy")
        self.assertEqual(second["status"], "healthy")
        db = self.repo.store.connect()
        try:
            advisory = db.execute("SELECT advisory_id FROM security_advisories WHERE source_id='openssh'").fetchone()
            cves = [row[0] for row in db.execute("SELECT cve_id FROM advisory_vulnerabilities WHERE advisory_id=?", (aid,))]
            state = db.execute("SELECT is_favorite,note FROM user_advisory_state WHERE subject_id='subject-1' AND advisory_id=?", (aid,)).fetchone()
            count = db.execute("SELECT COUNT(*) FROM security_advisories WHERE source_id='openssh'").fetchone()[0]
        finally:
            db.close()
        self.assertEqual(advisory[0], aid)
        self.assertEqual(cves, ["CVE-2025-26465"])
        self.assertEqual(tuple(state), (1, "reviewed"))
        self.assertEqual(count, 1)

    def test_ubuntu_usn_feed_and_openvex_parser_validate_canonical_identity_and_purls(self):
        rss = b'''<rss version="2.0"><channel><item>
<title>USN-9727-1: TinyXML2 vulnerabilities</title>
<link>https://ubuntu.com/security/notices/USN-9727-1</link>
<pubDate>Tue, 08 Dec 2026 16:03:02 +0000</pubDate></item></channel></rss>'''
        item = parse_usn_feed(rss)[0]
        self.assertEqual(item["advisory_id"], "USN-9727-1")
        vex = {"@context": "https://openvex.dev/ns/v0.2.0",
            "@id": "https://github.com/canonical/ubuntu-security-notices/blob/main/vex/usn/USN-9727-1",
            "author": "Canonical Ltd.", "timestamp": "2026-12-09T00:39:47.447847Z", "version": 1,
            "statements": [{"vulnerability": {"@id": item["url"], "name": "USN-9727-1",
                "description": "TinyXML2 security issue.", "aliases": ["CVE-2024-50614", "CVE-2024-50615"]},
                "timestamp": "2026-12-08T16:03:02Z", "products": [
                    {"@id": "pkg:deb/ubuntu/tinyxml2@9.0.0+dfsg-3ubuntu0.22.04.1?arch=source&distro=jammy"}],
                "status": "fixed", "status_notes": "Published update."}]}
        parsed = parse_usn_vex(vex, "USN-9727-1")
        self.assertEqual(parsed["cve_ids"], ["CVE-2024-50614", "CVE-2024-50615"])
        self.assertEqual(parsed["version"], 1)
        self.assertEqual(parsed["source_modified_at"], "2026-12-09T00:39:47.447847Z")
        product = parsed["statements"][0]["products"][0]
        self.assertEqual((product["package_name"], product["fixed_version"], product["release_name"]),
                         ("tinyxml2", "9.0.0+dfsg-3ubuntu0.22.04.1", "jammy"))
        with self.assertRaisesRegex(ValueError, "ubuntu_usn_feed_link_invalid"):
            parse_usn_feed(rss.replace(b"ubuntu.com", b"evil.example"))
        invalid = json.loads(json.dumps(vex))
        invalid["statements"][0]["status"] = "affected"
        with self.assertRaisesRegex(ValueError, "ubuntu_usn_vex_status_invalid"):
            parse_usn_vex(invalid, "USN-9727-1")

    def test_ubuntu_usn_index_rejects_truncation_and_invalid_entries(self):
        tree_sha = "a" * 40
        directory = [{"name": "usn", "type": "dir", "sha": tree_sha}]
        tree = {"sha": tree_sha, "truncated": False, "tree": [
            {"path": "USN-9727-1.json", "type": "blob", "sha": "b" * 40, "size": 123}]}
        parsed_sha, rows = parse_usn_index(directory, tree)
        self.assertEqual(parsed_sha, tree_sha)
        self.assertEqual(rows[0]["advisory_id"], "USN-9727-1")
        self.assertIsNone(rows[0]["source_published_at"])
        with self.assertRaisesRegex(ValueError, "ubuntu_usn_index_truncated"):
            parse_usn_index(directory, {**tree, "truncated": True})
        with self.assertRaisesRegex(ValueError, "ubuntu_usn_index_entry_invalid"):
            parse_usn_index(directory, {**tree, "tree": [{**tree["tree"][0], "size": 2_500_000}]})

        class FakeHTTP:
            calls = []
            def get(self, _source, url, **kwargs):
                self.calls.append((url, kwargs))
                if "contents/vex" in url:
                    if kwargs.get("allow_not_modified"):
                        return type("R", (), {"status": 304, "headers": {"ETag": '"dir-1"'}, "body": b""})()
                    body = json.dumps(directory).encode()
                    return type("R", (), {"status": 200, "headers": {"ETag": '"dir-1"'}, "body": body})()
                return type("R", (), {"status": 200, "headers": {"ETag": '"tree-1"'}, "body": json.dumps(tree).encode()})()
            def get_json(self, source, url, **kwargs):
                response = self.get(source, url, **kwargs)
                return json.loads(response.body.decode()), response
        source = UbuntuUSNVEXSource(http=FakeHTTP())
        snapshot, _tree_etag, etag = source.fetch_index()
        self.assertEqual(len(snapshot["rows"]), 1)
        self.assertEqual(source.fetch_index(etag=etag), (None, None, etag))
        self.assertEqual(len(source.http.calls), 3)

    def test_ubuntu_usn_detail_must_match_indexed_git_blob_sha(self):
        value = {"@context": "https://openvex.dev/ns/v0.2.0",
            "@id": "https://github.com/canonical/ubuntu-security-notices/blob/main/vex/usn/USN-9727-1",
            "author": "Canonical Ltd.", "timestamp": "2026-12-09T10:00:00Z", "version": 1,
            "statements": [{"vulnerability": {"@id": "https://ubuntu.com/security/notices/USN-9727-1",
                "name": "USN-9727-1", "aliases": ["CVE-2026-12345"], "description": "Fix."},
                "timestamp": "2026-12-09T10:00:00Z", "products": [], "status": "fixed"}]}
        body = json.dumps(value, separators=(",", ":")).encode("utf-8")
        expected = __import__("hashlib").sha1(b"blob " + str(len(body)).encode() + b"\0" + body).hexdigest()
        class FakeHTTP:
            def get(self, *_args, **_kwargs):
                return type("R", (), {"status": 200, "headers": {}, "body": body + b" "})()
            def get_json(self, _source, url, **_kwargs):
                requested_sha = url.rsplit("/", 1)[-1]
                encoded_body = base64.b64encode(body).decode()
                blob = {"sha": requested_sha, "encoding": "base64",
                    "content": encoded_body[:60] + "\n" + encoded_body[60:], "size": len(body)}
                encoded = json.dumps(blob).encode()
                return blob, type("R", (), {"body": encoded})()
        source = UbuntuUSNVEXSource(http=FakeHTTP())
        parsed, _raw = source.fetch_vex("USN-9727-1", expected_sha=expected)
        self.assertEqual(parsed["cve_ids"], ["CVE-2026-12345"])
        with self.assertRaises(FeedError) as error:
            source.fetch_vex("USN-9727-1", expected_sha="0" * 40)
        self.assertEqual(error.exception.code, "ubuntu_usn_blob_sha_mismatch")

    def test_ubuntu_usn_archive_index_imports_history_and_reconciles_changed_blobs(self):
        class Source:
            def __init__(self): self.revision = 1; self.vex_calls = 0; self.expected_hashes = []
            def fetch_feed(self, **_kwargs): return None, '"rss"', None
            def fetch_index(self, *, etag=None):
                revision = self.revision
                row = {"advisory_id": "USN-9727-1", "blob_sha": str(revision) * 40,
                    "title": "USN-9727-1", "url": "https://ubuntu.com/security/notices/USN-9727-1",
                    "source_published_at": None}
                return {"tree_sha": str(revision) * 40, "rows": [row]}, None, f'"index-{revision}"'
            def fetch_vex(self, external_key, *, expected_sha=None):
                self.vex_calls += 1
                self.expected_hashes.append(expected_sha)
                cve = "CVE-2026-12349" if self.revision == 1 else "CVE-2026-12350"
                return {"advisory_id": external_key, "version": self.revision,
                    "source_modified_at": f"2026-12-0{self.revision}T00:00:00Z",
                    "cve_ids": [cve], "summary": "Historical Ubuntu notice.",
                    "statements": [{"cve_ids": [cve], "timestamp": "2026-12-01T00:00:00Z",
                        "status_notes": "Fixed.", "products": []}]}, {"revision": self.revision}

        source = Source()
        self.sources["ubuntu-usn"] = source
        first = self.service._run_source("ubuntu-usn", self.now)
        self.assertEqual((first["status"], first["records_seen"]), ("healthy", 1))
        db = self.repo.store.connect()
        try:
            aid = db.execute("SELECT advisory_id FROM security_advisories WHERE source_id='ubuntu-usn'").fetchone()[0]
        finally:
            db.close()
        self.repo.save_user_state("subject-1", aid, {"is_favorite": True, "note": "keep"})
        source.revision = 2
        second = self.service._run_source("ubuntu-usn", self.now + timedelta(minutes=15))
        self.assertEqual((second["status"], second["records_seen"]), ("healthy", 1))
        db = self.repo.store.connect()
        try:
            keys = [row[0] for row in db.execute("SELECT cve_id FROM advisory_vulnerabilities WHERE advisory_id=?", (aid,))]
            state = db.execute("SELECT is_favorite,note FROM user_advisory_state WHERE subject_id='subject-1' AND advisory_id=?", (aid,)).fetchone()
            history = db.execute("SELECT COUNT(*) FROM advisory_observations WHERE advisory_id=?", (aid,)).fetchone()[0]
            revisions = db.execute("SELECT upstream_sha FROM source_advisory_index WHERE source_id='ubuntu-usn' AND external_key='USN-9727-1'").fetchone()[0]
        finally:
            db.close()
        self.assertEqual(keys, ["CVE-2026-12350"])
        self.assertEqual(tuple(state), (1, "keep"))
        self.assertEqual(history, 2)
        self.assertEqual(revisions, "2" * 40)
        self.assertEqual(source.expected_hashes, ["1" * 40, "2" * 40])

    def test_ubuntu_usn_blob_api_rate_limit_keeps_sha_queue_and_recovers(self):
        class Source:
            calls = 0
            row = {"advisory_id": "USN-9727-1", "blob_sha": "a" * 40,
                "title": "USN-9727-1", "url": "https://ubuntu.com/security/notices/USN-9727-1",
                "source_published_at": None}
            def fetch_feed(self, **_kwargs): return None, None, None
            def fetch_index(self, **_kwargs):
                return {"tree_sha": "b" * 40, "rows": [self.row]}, None, '"tree"'
            def fetch_vex(self, external_key, *, expected_sha=None):
                self.calls += 1
                if self.calls == 1:
                    raise FeedError("ubuntu-usn", "http_429")
                self.asserted_sha = expected_sha
                return {"advisory_id": external_key, "version": 1,
                    "source_modified_at": "2026-12-09T10:00:00Z", "cve_ids": [],
                    "summary": "USN body", "statements": []}, {"recovered": True}

        source = Source()
        self.sources["ubuntu-usn"] = source
        self.repo.request_sync(("ubuntu-usn",))
        failed = self.service.sync_due_sources()["ubuntu-usn"]
        self.assertEqual((failed["status"], failed["error_code"]), ("failed", "http_429"))
        queued = self.repo.source_import_queue_batch("ubuntu-usn", limit=1)[0]
        self.assertEqual(json.loads(queued["payload_json"])["blob_sha"], "a" * 40)
        self.now += timedelta(minutes=15)
        recovered = self.service.sync_due_sources()["ubuntu-usn"]
        self.assertEqual((recovered["status"], recovered["records_seen"]), ("healthy", 1))
        self.assertEqual(source.asserted_sha, "a" * 40)
        self.assertEqual(self.repo.source_import_queue_count("ubuntu-usn"), 0)

    def test_ubuntu_usn_sync_links_fixed_package_and_preserves_feed_validators(self):
        class Source:
            feed_calls = []

            def fetch_feed(self, *, etag=None, last_modified=None):
                self.feed_calls.append((etag, last_modified))
                if etag:
                    return None, etag, last_modified
                return [{"advisory_id": key, "title": f"{key}: PHP fix",
                    "url": f"https://ubuntu.com/security/notices/{key}",
                    "source_published_at": "2026-12-08T16:03:02Z"}
                    for key in ("USN-9727-1", "USN-9727-2")], '"feed-etag"', "Wed, 09 Dec 2026 12:00:00 GMT"

            def fetch_vex(self, external_key):
                self.keys = getattr(self, "keys", []) + [external_key]
                cves = ["CVE-2026-12349"] if external_key.endswith("1") else ["CVE-2026-12350", "CVE-2026-12351"]
                row = {"advisory_id": external_key, "source_modified_at": "2026-12-09T00:39:47Z",
                    "cve_ids": cves, "summary": "PHP security issue.",
                    "statements": [{"cve_ids": cves, "timestamp": "2026-12-08T16:03:02Z",
                        "status_notes": "Fixed.", "products": [{"package_name": "php8.2",
                            "fixed_version": "8.2.30-0ubuntu0.22.04.1", "release_name": "jammy",
                            "purl": f"pkg:deb/ubuntu/php8.2@8.2.30-0ubuntu0.22.04.1?arch=source&distro=jammy"}]}]}
                return row, {"fixture": "openvex"}

        source = Source()
        self.sources["ubuntu-usn"] = source
        result = self.service._run_source("ubuntu-usn", self.now)
        self.assertEqual(result["status"], "healthy")
        self.assertEqual((result["records_seen"], result["records_changed"]), (2, 2))
        self.assertEqual(source.keys, ["USN-9727-1", "USN-9727-2"])
        db = self.repo.store.connect()
        try:
            links = [row[0] for row in db.execute("""SELECT p.product_id FROM advisory_products p
                JOIN security_advisories a USING(advisory_id) WHERE a.source_id='ubuntu-usn'""").fetchall()]
            fixed = db.execute("""SELECT product_id,package_name,release_name,version_fixed,claim_json
                FROM affected_versions WHERE source_id='ubuntu-usn' AND status='affected'""").fetchall()
            ambiguous_fixed = db.execute("""SELECT COUNT(*) FROM affected_versions WHERE source_id='ubuntu-usn'
                AND cve_id IN ('CVE-2026-12350','CVE-2026-12351')""").fetchone()[0]
        finally:
            db.close()
        self.assertEqual(set(links), {"ubuntu", "php"})
        self.assertIn(("php", "php8.2", "jammy", "8.2.30-0ubuntu0.22.04.1"),
                      [tuple(row[:4]) for row in fixed])
        self.assertIn("Fixed.", json.loads(fixed[0][4])["status_notes"])
        self.assertEqual(ambiguous_fixed, 0)
        cursor = json.loads(self.repo.source_sync_states(("ubuntu-usn",))["ubuntu-usn"]["cursor"])
        self.assertEqual(cursor["etag"], '"feed-etag"')
        self.assertEqual(self.repo.source_import_queue_count("ubuntu-usn"), 0)
        result = self.service._run_source("ubuntu-usn", self.now + timedelta(minutes=15))
        self.assertEqual(result["status"], "healthy")
        self.assertEqual(source.feed_calls[-1], ('"feed-etag"', "Wed, 09 Dec 2026 12:00:00 GMT"))

    def test_ubuntu_usn_rechecks_recent_vex_revisions_and_reconciles_old_cves(self):
        class Source:
            def __init__(self): self.revision = 1; self.vex_calls = 0
            def fetch_feed(self, **_kwargs):
                return [{"advisory_id": "USN-9727-1", "title": "USN-9727-1: PHP fix",
                    "url": "https://ubuntu.com/security/notices/USN-9727-1",
                    "source_published_at": "2026-12-08T16:03:02Z"}], None, None
            def fetch_vex(self, external_key):
                self.vex_calls += 1
                cve = "CVE-2026-12349" if self.revision == 1 else "CVE-2026-12350"
                version = "8.2.29-0ubuntu0.22.04.1" if self.revision == 1 else "8.2.30-0ubuntu0.22.04.1"
                row = {"advisory_id": external_key, "version": self.revision,
                    "source_modified_at": f"2026-12-0{8 + self.revision}T00:00:00Z",
                    "cve_ids": [cve], "summary": "PHP security issue.",
                    "statements": [{"cve_ids": [cve], "timestamp": "2026-12-08T16:03:02Z",
                        "status_notes": f"Revision {self.revision}.", "products": [
                            {"package_name": "php8.2", "fixed_version": version, "release_name": "jammy",
                             "purl": f"pkg:deb/ubuntu/php8.2@{version}?arch=source&distro=jammy"}]}]}
                return row, {"version": self.revision}

        source = Source()
        self.sources["ubuntu-usn"] = source
        first = self.service._run_source("ubuntu-usn", self.now)
        db = self.repo.store.connect()
        try:
            aid = db.execute("SELECT advisory_id FROM security_advisories WHERE source_id='ubuntu-usn'").fetchone()[0]
            db.execute("UPDATE security_advisories SET last_imported_at=? WHERE advisory_id=?",
                (self.now.isoformat().replace("+00:00", "Z"), aid))
            db.commit()
        finally:
            db.close()
        self.repo.save_user_state("subject-1", aid, {"is_favorite": True, "note": "keep this"})
        source.revision = 2
        early = self.service._run_source("ubuntu-usn", self.now + timedelta(hours=12))
        self.assertEqual(early["records_seen"], 0)
        self.assertEqual(source.vex_calls, 1)
        revised = self.service._run_source("ubuntu-usn", self.now + timedelta(hours=36, seconds=1))
        self.assertEqual((first["status"], revised["status"]), ("healthy", "healthy"))
        self.assertEqual(source.vex_calls, 2)
        db = self.repo.store.connect()
        try:
            advisory_cves = [row[0] for row in db.execute(
                "SELECT cve_id FROM advisory_vulnerabilities WHERE advisory_id=?", (aid,))]
            history = db.execute("SELECT COUNT(*) FROM advisory_observations WHERE advisory_id=?", (aid,)).fetchone()[0]
            latest_old_claim = db.execute("SELECT status FROM affected_versions WHERE source_id='ubuntu-usn' AND cve_id='CVE-2026-12349' ORDER BY observed_at DESC,assertion_id DESC LIMIT 1").fetchone()
            state = db.execute("SELECT is_favorite,note FROM user_advisory_state WHERE subject_id='subject-1' AND advisory_id=?", (aid,)).fetchone()
        finally:
            db.close()
        self.assertEqual(advisory_cves, ["CVE-2026-12350"])
        self.assertEqual(history, 2)
        self.assertEqual(latest_old_claim[0], "withdrawn")
        self.assertEqual(tuple(state), (1, "keep this"))

    def test_ubuntu_usn_missing_vex_stays_queued_and_retries_on_source_cadence(self):
        class Source:
            missing_calls = 0

            def fetch_feed(self, **_kwargs):
                return [{"advisory_id": key, "title": f"{key}: PHP fix",
                    "url": f"https://ubuntu.com/security/notices/{key}",
                    "source_published_at": "2026-12-08T16:03:02Z"}
                    for key in ("USN-9727-1", "USN-9727-2")], None, None

            def fetch_vex(self, key):
                if key.endswith("-2"):
                    self.missing_calls += 1
                if key.endswith("-2") and self.missing_calls == 1:
                    raise FeedError("ubuntu-usn", "http_404")
                return {"advisory_id": key, "source_modified_at": "2026-12-09T00:39:47Z",
                    "cve_ids": [], "summary": "No CVE in fixture.", "statements": []}, {"fixture": True}

        source = Source()
        self.sources["ubuntu-usn"] = source
        failed = self.service._run_source("ubuntu-usn", self.now)
        self.assertEqual(failed["status"], "failed")
        self.assertEqual(failed["error_code"], "vex_document_not_published")
        self.assertEqual((failed["records_seen"], failed["records_changed"]), (1, 1))
        self.assertEqual(self.repo.source_import_queue_count("ubuntu-usn"), 1)
        cursor = json.loads(self.repo.source_sync_states(("ubuntu-usn",))["ubuntu-usn"]["cursor"])
        self.assertEqual(cursor["mode"], "complete")
        succeeded = self.service._run_source("ubuntu-usn", self.now + timedelta(minutes=15))
        self.assertEqual(succeeded["status"], "healthy")
        self.assertEqual(succeeded["records_seen"], 1)
        self.assertEqual(self.repo.source_import_queue_count("ubuntu-usn"), 0)

    def test_stream_reader_rejects_oversize_and_invalid_trailing_json(self):
        class Response(BytesIO):
            def read(self, size=-1):
                return super().read(min(size, 4))

        with self.assertRaisesRegex(FeedError, "response_too_large"):
            list(JSONObjectStream(Response(b'{"a":"123456789"}'), source_id="debian",
                                  max_bytes=8).iter_items())
        with self.assertRaisesRegex(FeedError, "json_invalid"):
            list(JSONObjectStream(Response(b'{"a":1} garbage'), source_id="debian",
                                  max_bytes=100).iter_items())

    def test_transport_maps_http_429_without_leaking_server_message(self):
        def opener_factory(_source, _hosts):
            class Opener:
                def open(self, request, timeout):
                    raise HTTPError(request.full_url, 429, "synthetic rate limit", {}, None)
            return Opener()

        client = SafeHTTPClient(opener_factory=opener_factory)
        with self.assertRaises(FeedError) as caught:
            client.get("nvd", "https://services.nvd.nist.gov/test",
                       allowed_hosts={"services.nvd.nist.gov"})
        self.assertEqual(caught.exception.code, "http_429")
        self.assertNotIn("synthetic rate limit", str(caught.exception))

    def test_transport_allows_bounded_http_304_only_when_requested(self):
        def opener_factory(_source, _hosts):
            class Opener:
                def open(self, request, timeout):
                    raise HTTPError(request.full_url, 304, "not modified", {"ETag": '"v1"'}, None)
            return Opener()

        client = SafeHTTPClient(opener_factory=opener_factory)
        response = client.get("openssl", "https://www.openssl-library.org/news/vulnerabilities/",
            allowed_hosts={"www.openssl-library.org"}, headers={"If-None-Match": '"v1"'},
            allow_not_modified=True)
        self.assertEqual(response.status, 304)
        self.assertEqual(response.body, b"")
        self.assertEqual(response.headers.get("ETag"), '"v1"')

    def test_transport_ignores_environment_proxy_configuration(self):
        class Opener:
            def open(self, request, timeout):
                raise HTTPError(request.full_url, 429, "fixture", {}, None)

        with patch.dict(os.environ, {"HTTPS_PROXY": "http://127.0.0.1:8080",
                                     "https_proxy": "http://127.0.0.1:8080"}), \
             patch("security_watcher.sources.http.build_opener", return_value=Opener()) as build:
            client = SafeHTTPClient()
            with self.assertRaises(FeedError):
                client.get("nvd", "https://services.nvd.nist.gov/test",
                           allowed_hosts={"services.nvd.nist.gov"})
        handlers = build.call_args.args
        proxy_handlers = [handler for handler in handlers if isinstance(handler, ProxyHandler)]
        self.assertEqual(len(proxy_handlers), 1)
        self.assertEqual(proxy_handlers[0].proxies, {})

    def test_nvd_parser_extracts_bounded_cpe_match_fields(self):
        wrapper = {"cve": {"id": "CVE-2025-12345", "published": "2025-01-01T00:00:00Z",
                           "lastModified": "2025-01-02T00:00:00Z", "descriptions": [],
                           "metrics": {}, "weaknesses": [],
                           "configurations": [{"nodes": [{"cpeMatch": [{
                               "criteria": "cpe:2.3:o:canonical:ubuntu_linux:24.04:*:*:*:*:*:*:*",
                               "vulnerable": True, "versionEndIncluding": "24.04.1"}]}]}]}}
        _vulnerability, normalized = parse_nvd_record(wrapper)
        self.assertEqual(normalized["cpe_matches"][0]["versionEndIncluding"], "24.04.1")
        products = SecurityWatcherSyncService._nvd_product_matches(
            normalized["cpe_matches"], {"canonical:ubuntu_linux": "ubuntu"})
        self.assertEqual(products[0][0], "ubuntu")

    def test_nvd_historical_page_filters_publication_dates(self):
        class HTTP:
            url = None

            def get_json(self, _source, url, **_kwargs):
                self.url = url
                return {"vulnerabilities": [], "totalResults": 0}, type("Response", (), {"body": b""})()

        http = HTTP()
        source = NVDSource(http=http)
        source.fetch_published_page(datetime(1999, 1, 1, tzinfo=timezone.utc),
                                    datetime(1999, 5, 1, tzinfo=timezone.utc))
        params = parse_qs(urlsplit(http.url).query)
        self.assertIn("pubStartDate", params)
        self.assertIn("pubEndDate", params)
        self.assertNotIn("lastModStartDate", params)
        with self.assertRaisesRegex(ValueError, "nvd_window_exceeds_api_limit"):
            source.fetch_published_page(datetime(1999, 1, 1, tzinfo=timezone.utc),
                                        datetime(1999, 5, 2, tzinfo=timezone.utc))

    def test_ubuntu_query_uses_versioned_ecosystem(self):
        query = _queries(("linux",), ("22.04:LTS", "24.04:LTS", "26.04:LTS"))
        self.assertEqual([item["package"]["ecosystem"] for item in query],
                         ["Ubuntu:22.04:LTS", "Ubuntu:24.04:LTS", "Ubuntu:26.04:LTS"])

    def test_ubuntu_adapter_handles_id_only_querybatch_and_fetches_full_record(self):
        class HTTP:
            def post_json(self, _source, _url, _payload, **_kwargs):
                return ({"results": [{"vulns": [{"id": "USN-1000-1", "modified": "2026-12-09"}],
                                      "next_page_token": "page-token"}]}, object())

            def get_json(self, _source, _url, **_kwargs):
                return ({"id": "USN-1000-1", "upstream": ["CVE-2025-12345"]}, object())

        source = UbuntuOSVSource(http=HTTP())
        query = {"package": {"name": "linux", "ecosystem": "Ubuntu:24.04:LTS"}}
        result = source.query_batch([query])
        self.assertEqual(result[0]["vulns"][0]["id"], "USN-1000-1")
        self.assertEqual(result[0]["next_page_token"], "page-token")
        detail = source.fetch_vulnerability("USN-1000-1")
        self.assertEqual(cve_ids_from_osv(detail), ("CVE-2025-12345",))

    def test_freebsd_source_paginates_and_preserves_cve_product_and_fix_claims(self):
        class FreeBSDSource(FakeSource):
            def __init__(self):
                super().__init__("freebsd")
                self.entries = [{"advisory_id": f"FreeBSD-SA-26:{index:02}.test", "date": "2026-12-01",
                                "url": "https://www.freebsd.org/security/advisories/test.asc"}
                               for index in range(1, 10)]

            def fetch_index(self):
                return self.entries

            def fetch_advisory(self, entry):
                number = int(entry["advisory_id"].split(":")[1].split(".")[0])
                cve_id = f"CVE-2026-{12000 + number}"
                return {"advisory_id": entry["advisory_id"].upper(), "title": "FreeBSD advisory",
                        "summary": "Affected FreeBSD releases", "announced": "2026-12-01",
                        "cve_ids": (cve_id,), "affected": "All supported versions",
                        "corrected": [{"corrected_at": "2026-12-01", "branch": "releng/14.5",
                                       "fixed_version": "14.5-RELEASE-p5"}],
                        "raw": {"cleartext": "fixture", "signature_present": True},
                        "url": entry["url"], "source_published_at": entry["date"]}

        source = FreeBSDSource()
        self.sources["freebsd"] = source
        self.repo.request_sync(("freebsd",))
        first = self.service.sync_due_sources()["freebsd"]
        self.assertEqual(first["records_seen"], 8)
        state = self.repo.source_sync_states(("freebsd",))["freebsd"]
        self.assertTrue(state["force_requested_at"])
        second = self.service.sync_due_sources()["freebsd"]
        self.assertEqual(second["records_seen"], 1)
        self.assertIsNone(self.repo.source_sync_states(("freebsd",))["freebsd"]["force_requested_at"])
        rows = self.repo.list_advisories()
        self.assertEqual(len(rows), 9)
        cve = "CVE-2026-12001"
        db = self.repo.store.connect()
        try:
            row = db.execute("""SELECT product_id,release_name,version_fixed FROM affected_versions
                WHERE source_id='freebsd' AND cve_id=?""", (cve,)).fetchone()
        finally:
            db.close()
        self.assertEqual(tuple(row), ("freebsd", "releng/14.5", "14.5-RELEASE-p5"))

    def test_nginx_manufacturer_sync_saves_vendor_version_assertions_and_resumes(self):
        class NginxSource(FakeSource):
            def __init__(self):
                super().__init__("nginx")
                self.advisories = []
                for n in range(1, 10):
                    cve_id = f"CVE-2026-{13000+n}"
                    self.advisories.append({"external_key": cve_id, "cve_ids": (cve_id,),
                        "title": "Nginx issue", "summary": "Vulnerable: 1.30.0-1.30.2 Not vulnerable: 1.30.3+",
                        "affected": [{"introduced": "1.30.0", "last_affected": "1.30.2",
                                      "branch": "1.30", "fixed": None}],
                        "fixed": [{"introduced": None, "last_affected": None,
                                   "branch": "1.30", "fixed": "1.30.3"}],
                        "raw": {"text": "vendor fixture"}})

            def fetch_advisories(self):
                return self.advisories

        self.sources["nginx"] = NginxSource()
        self.repo.request_sync(("nginx",))
        first = self.service.sync_due_sources()["nginx"]
        self.assertEqual(first["records_seen"], 8)
        second = self.service.sync_due_sources()["nginx"]
        self.assertEqual(second["records_seen"], 1)
        db = self.repo.store.connect()
        try:
            rows = db.execute("""SELECT product_id,version_introduced,version_last_affected,
                version_fixed FROM affected_versions WHERE source_id='nginx' AND cve_id='CVE-2026-13001'
                ORDER BY version_fixed""").fetchall()
        finally:
            db.close()
        self.assertEqual(len(rows), 2)
        self.assertTrue(all(row["product_id"] == "nginx" for row in rows))
        self.assertEqual({row["version_fixed"] for row in rows}, {None, "1.30.3"})

    def test_apache_httpd_sync_records_cves_versions_and_paginates(self):
        class ApacheSource(FakeSource):
            def __init__(self):
                super().__init__("apache-httpd")
                self.etag = '"fixture-apache"'
                self.last_modified = "Wed, 09 Dec 2026 16:00:00 GMT"
                self.snapshot_sha256 = "fixture-snapshot"
                self.advisories = [{"external_key": f"CVE-2026-{14000+n}",
                    "cve_ids": (f"CVE-2026-{14000+n}",), "title": "Apache issue",
                    "summary": "Affects | 2.4.60 through 2.4.70",
                    "severity": "important" if n == 2 else "moderate",
                    "affected": [{"introduced": "2.4.60", "last_affected": "2.4.70", "branch": "2.4", "fixed": None}],
                    "fixed": [{"introduced": None, "last_affected": None, "branch": "2.4", "fixed": "2.4.71"}],
                    "raw": {"text": "vendor fixture"}} for n in range(1, 10)]

            def fetch_advisories(self, *, etag=None, last_modified=None):
                self.assert_conditionals = (etag, last_modified)
                return None if etag else self.advisories

        self.sources["apache-httpd"] = ApacheSource()
        self.repo.request_sync(("apache-httpd",))
        self.assertEqual(self.service.sync_due_sources()["apache-httpd"]["records_seen"], 8)
        self.assertEqual(self.service.sync_due_sources()["apache-httpd"]["records_seen"], 1)
        self.assertEqual(self.service._sync_apache_httpd(self.service.clock())[0], 0)
        self.assertEqual(self.sources["apache-httpd"].assert_conditionals,
            ('"fixture-apache"', "Wed, 09 Dec 2026 16:00:00 GMT"))
        self.assertEqual(self.repo.source_import_queue_count("apache-httpd"), 0)
        from security_watcher.models import stable_advisory_id
        advisory_id = stable_advisory_id("apache-httpd", "CVE-2026-14001")
        self.assertEqual(self.repo.advisory_risk_details([advisory_id])[advisory_id]["vendor_severity"],
            [{"source_id": "apache-httpd", "severity": "moderate"}])
        important_id = stable_advisory_id("apache-httpd", "CVE-2026-14002")
        self.assertEqual(self.repo.advisory_risk_details([important_id])[important_id]["vendor_severity"],
            [{"source_id": "apache-httpd", "severity": "important"}])
        db = self.repo.store.connect()
        try:
            rows = db.execute("""SELECT product_id,version_introduced,version_last_affected,
                version_fixed FROM affected_versions WHERE source_id='apache-httpd' AND cve_id='CVE-2026-14001'
                ORDER BY version_fixed""").fetchall()
        finally:
            db.close()
        self.assertEqual({tuple(row) for row in rows}, {
            ("apache-http-server", "2.4.60", "2.4.70", None),
            ("apache-http-server", None, None, "2.4.71"),
        })

    def test_apache_changed_snapshot_replaces_queue_with_current_records(self):
        self.repo.replace_source_import_queue_snapshot("apache-httpd", [
            {"external_key": "CVE-2026-12001", "title": "old"},
            {"external_key": "CVE-2026-12002", "title": "retained"},
        ], queued_at="2026-12-09T10:00:00Z")
        self.repo.replace_source_import_queue_snapshot("apache-httpd", [
            {"external_key": "CVE-2026-12002", "title": "updated"},
            {"external_key": "CVE-2026-12003", "title": "new"},
        ], queued_at="2026-12-09T11:00:00Z")
        rows = self.repo.source_import_queue_batch("apache-httpd", limit=10)
        self.assertEqual([row["external_key"] for row in rows],
            ["CVE-2026-12002", "CVE-2026-12003"])
        self.assertEqual([__import__("json").loads(row["payload_json"])["title"] for row in rows],
            ["updated", "new"])
        self.assertEqual(self.repo.source_import_queue_count("apache-httpd"), 2)

    def test_apache_queue_recovers_after_interrupted_batch_without_redownloading_snapshot(self):
        class ApacheSource(FakeSource):
            etag = '"fixture-apache-recovery"'
            last_modified = "Wed, 09 Dec 2026 16:00:00 GMT"
            snapshot_sha256 = "fixture-apache-recovery-hash"
            def __init__(self):
                super().__init__("apache-httpd")
                self.advisories = [{"external_key": f"CVE-2026-{15000+n}",
                    "cve_ids": (f"CVE-2026-{15000+n}",), "title": "Apache recovery",
                    "summary": "Vendor fixture", "severity": None,
                    "affected": [], "fixed": [], "raw": {"record": n}}
                    for n in range(1, 4)]
            def fetch_advisories(self, *, etag=None, last_modified=None):
                if etag:
                    self.conditional_seen = (etag, last_modified)
                    return None
                return self.advisories

        source = ApacheSource()
        self.sources["apache-httpd"] = source
        original = self.repo.upsert_advisory
        fail_once = {"armed": True}
        def interrupted(item, **kwargs):
            if item.external_key.endswith("15002") and fail_once["armed"]:
                fail_once["armed"] = False
                raise OSError("temporary storage interruption")
            return original(item, **kwargs)
        self.repo.upsert_advisory = interrupted
        first = self.service._run_source("apache-httpd", self.now)
        self.assertEqual(first["status"], "failed")
        self.assertEqual(self.repo.source_import_queue_count("apache-httpd"), 2)
        self.repo.upsert_advisory = original
        second = self.service._run_source("apache-httpd", self.now)
        self.assertEqual((second["status"], second["records_seen"]), ("healthy", 2))
        self.assertEqual(source.conditional_seen,
            ('"fixture-apache-recovery"', "Wed, 09 Dec 2026 16:00:00 GMT"))
        self.assertEqual(self.repo.source_import_queue_count("apache-httpd"), 0)
        db = self.repo.store.connect()
        try:
            self.assertEqual(db.execute("SELECT COUNT(*) FROM security_advisories WHERE source_id='apache-httpd'").fetchone()[0], 3)
        finally:
            db.close()

    def test_apache_snapshot_reconciles_unpublished_and_removed_records(self):
        class ApacheSnapshotSource(FakeSource):
            def __init__(self):
                super().__init__("apache-httpd")
                self.etag = '"snapshot-one"'
                self.last_modified = "Wed, 09 Dec 2026 16:00:00 GMT"
                self.snapshot_sha256 = "snapshot-one"
                self.advisories = []
            def fetch_advisories(self, *, etag=None, last_modified=None):
                self.conditional_seen = (etag, last_modified)
                return self.advisories

        def advisory(cve_id, *, source_status="active"):
            return {"external_key": cve_id,
                "cve_ids": (cve_id,) if source_status == "active" else (),
                "title": f"Apache {cve_id}", "summary": "Official fixture",
                "severity": "important" if source_status == "active" else None,
                "published_at": "2026-01-02" if source_status == "active" else None,
                "source_modified_at": None,
                "source_status": source_status,
                "affected": ([{"introduced": "2.4.60", "last_affected": "2.4.70",
                    "branch": "2.4", "raw": {"version_affected": "<="}}]
                    if source_status == "active" else []),
                "fixed": ([{"fixed": "2.4.71", "branch": "2.4", "raw": {"release": "2.4.71"}}]
                    if source_status == "active" else []),
                "raw": {"state": "PUBLIC" if source_status == "active" else "REVIEW"}}

        source = ApacheSnapshotSource()
        self.sources["apache-httpd"] = source
        first_cve, removed_cve, current_cve = ("CVE-2026-15101", "CVE-2026-15102", "CVE-2026-15103")
        source.advisories = [advisory(first_cve), advisory(removed_cve)]
        self.assertEqual(self.service._run_source("apache-httpd", self.now)["status"], "healthy")
        first_id = stable_advisory_id("apache-httpd", first_cve)
        removed_id = stable_advisory_id("apache-httpd", removed_cve)
        self.repo.save_user_state("principal-opaque", first_id,
            {"is_favorite": True, "note": "Vigiar revisão"})
        self.repo.save_user_state("principal-opaque", removed_id,
            {"is_favorite": True, "note": "Vigiar remoção"})
        source.etag = '"snapshot-two"'
        source.last_modified = "Wed, 09 Dec 2026 17:00:00 GMT"
        source.snapshot_sha256 = "snapshot-two"
        source.advisories = [advisory(first_cve, source_status="unpublished"),
                             advisory(current_cve)]
        second = self.service._run_source("apache-httpd", self.now)
        self.assertEqual((second["status"], second["records_seen"]), ("healthy", 3))
        self.assertEqual(source.conditional_seen,
            ('"snapshot-one"', "Wed, 09 Dec 2026 16:00:00 GMT"))
        rows = {row["external_key"]: row for row in
            self.repo.list_advisories(limit=20, subject_id="principal-opaque", state_filter="all")}
        self.assertEqual(rows[first_cve]["source_status"], "unpublished")
        self.assertEqual(rows[removed_cve]["source_status"], "withdrawn")
        self.assertEqual(rows[current_cve]["source_status"], "active")
        for cve, state in ((first_cve, rows[first_cve]), (removed_cve, rows[removed_cve])):
            self.assertEqual((state["cve_ids"], state["product_ids"]), ([], []))
            self.assertTrue(state["is_favorite"])
            self.assertIn("Vigiar", state["note"])
            aid = stable_advisory_id("apache-httpd", cve)
            self.assertEqual(self.repo.advisory_risk_details([aid])[aid]["fixed_versions"], [])
        self.assertEqual(self.repo.source_import_queue_count("apache-httpd"), 0)

    def test_apache_rate_limit_keeps_cursor_and_recovers_after_cooldown(self):
        from security_watcher.sources.http import FeedError
        class RateLimitedApacheSource(FakeSource):
            etag = '"rate-limit-fixture"'
            last_modified = "Wed, 09 Dec 2026 16:00:00 GMT"
            snapshot_sha256 = "rate-limit-fixture-hash"
            def __init__(self):
                super().__init__("apache-httpd")
                self.fail = True
                self.advisories = [{"external_key": "CVE-2026-15199",
                    "cve_ids": ("CVE-2026-15199",), "title": "Apache retry",
                    "summary": "Fixture", "severity": None,
                    "published_at": None, "source_modified_at": None,
                    "affected": [], "fixed": [], "raw": {"record": "retry"}}]
            def fetch_advisories(self, *, etag=None, last_modified=None):
                if self.fail:
                    raise FeedError("apache-httpd", "http_429")
                return None if etag else self.advisories

        source = RateLimitedApacheSource()
        self.sources["apache-httpd"] = source
        self.repo.request_sync(("apache-httpd",))
        first = self.service.sync_due_sources()["apache-httpd"]
        state = self.repo.source_sync_states(("apache-httpd",))["apache-httpd"]
        self.assertEqual((first["status"], first["error_code"], state.get("cursor")),
            ("failed", "http_429", None))
        self.now += timedelta(minutes=14)
        self.assertEqual(self.service.sync_due_sources(), {})
        source.fail = False
        self.now += timedelta(minutes=1)
        recovered = self.service.sync_due_sources()["apache-httpd"]
        self.assertEqual((recovered["status"], recovered["records_seen"]), ("healthy", 1))
        self.assertEqual(self.repo.source_import_queue_count("apache-httpd"), 0)

    def test_github_repository_sync_keeps_no_cve_advisory_attached_to_product(self):
        class GitHubSource:
            source_id = "caddy"
            catalog_product_id = "caddy"
            owner, repo = "caddyserver", "caddy"
            def __init__(self):
                self.pages = {1: [{"id": f"GHSA-2345-abcd-{n:04d}"} for n in range(1, 10)],
                              2: [{"id": "GHSA-3456-bcde-4567"}]}
            def fetch_listing(self, page):
                return self.pages[page], (2 if page == 1 else None)
            def fetch_advisory(self, ghsa_id):
                has_cve = ghsa_id.endswith("0001")
                return {"external_key": ghsa_id, "cve_ids": ("CVE-2025-12345",) if has_cve else (),
                    "title": "Caddy advisory", "summary": "official advisory",
                    "published_at": "2026-12-01T00:00:00Z", "severity": "high",
                    "affected_text": "< 2.0.1", "fixed": [{"branch": "2.0", "fixed": "2.0.1"}],
                    "raw": {"html_url": f"https://github.com/caddyserver/caddy/security/advisories/{ghsa_id}"}}

        self.sources["caddy"] = GitHubSource()
        self.repo.request_sync(("caddy",))
        first = self.service.sync_due_sources()["caddy"]
        second = self.service.sync_due_sources()["caddy"]
        third = self.service.sync_due_sources()["caddy"]
        self.assertEqual([first["records_seen"], second["records_seen"], third["records_seen"]], [8, 1, 1])
        no_cve = next(item for item in self.repo.list_advisories(state_filter="all")
                      if item["external_key"] == "GHSA-2345-abcd-0002")
        self.assertEqual(no_cve["cve_ids"], [])
        self.assertEqual(no_cve["product_ids"], ["caddy"])

    def test_php_advisory_sync_attaches_upstream_notice_to_php_product(self):
        class PHPSource:
            source_id = "php"
            catalog_product_id = "php"
            owner, repo = "php", "php-src"
            def fetch_listing(self, page):
                return ([{"id": "GHSA-2345-abcd-efgh"}], None)
            def fetch_advisory(self, ghsa_id):
                return {"external_key": ghsa_id, "cve_ids": ("CVE-2025-12345",),
                    "title": "PHP security issue", "summary": "official summary",
                    "published_at": "2025-01-02T03:04:05Z", "severity": "high",
                    "affected_text": "< 8.4.2", "fixed": [],
                    "raw": {"html_url": "https://github.com/php/php-src/security/advisories/" + ghsa_id}}
        self.sources["php"] = PHPSource()
        self.repo.request_sync(("php",))
        result = self.service.sync_due_sources()["php"]
        self.assertEqual(result["status"], "healthy")
        advisory = self.repo.list_advisories(state_filter="all")[0]
        self.assertEqual(advisory["product_ids"], ["php"])
        self.assertEqual(advisory["cve_ids"], ["CVE-2025-12345"])

    def test_mariadb_advisory_sync_preserves_product_and_fixed_branch_claims(self):
        class MariaDBSource:
            source_id = "mariadb"
            catalog_product_id = "mariadb"
            owner, repo = "MariaDB", "server"
            def fetch_listing(self, page):
                return ([{"id": "GHSA-m5gf-432r-g5jw"}], None)
            def fetch_advisory(self, ghsa_id):
                return {"external_key": ghsa_id, "cve_ids": ("CVE-2026-107814",),
                    "title": "MariaDB server issue", "summary": "official summary",
                    "published_at": "2026-09-21T17:34:15Z", "severity": "high",
                    "affected_text": "10.6.1-10.6.27, 10.11.1-10.11.18",
                    "fixed": [{"branch": "10.6", "fixed": "10.6.28"},
                              {"branch": "10.11", "fixed": "10.11.19"}],
                    "raw": {"html_url": "https://github.com/MariaDB/server/security/advisories/" + ghsa_id}}
        self.sources["mariadb"] = MariaDBSource()
        self.repo.request_sync(("mariadb",))
        result = self.service.sync_due_sources()["mariadb"]
        self.assertEqual(result["status"], "healthy")
        advisory = self.repo.list_advisories(state_filter="all")[0]
        self.assertEqual(advisory["product_ids"], ["mariadb"])
        db = self.repo.store.connect()
        try:
            rows = db.execute("""SELECT release_name,version_fixed FROM affected_versions
                WHERE source_id='mariadb' AND cve_id='CVE-2026-107814'""").fetchall()
        finally:
            db.close()
        self.assertEqual({tuple(row) for row in rows},
                         {("10.6", "10.6.28"), ("10.11", "10.11.19")})

    def test_proxmox_keeps_non_pve_notice_unlinked_and_preserves_explicit_fix_claim(self):
        class ProxmoxSource:
            source_id = "proxmox-ve"
            def __init__(self):
                self.calls = []
            @staticmethod
            def page_url(page):
                return f"https://forum.proxmox.com/threads/topic/page-{page}"
            def fetch_listing(self, page):
                self.calls.append(page)
                return ([{"external_key": "PSA-2026-00116", "revision": "1",
                    "cve_ids": ("CVE-2026-123456",), "published_at": "2026-11-27",
                    "packages": ["pve-access-control"], "fixed": [
                        {"package": "libpve-access-control", "fixed": "9.2.1"}],
                    "product_match": True, "title": "Proxmox security advisory PSA-2026-00116",
                    "summary": "Official Proxmox security advisory PSA-2026-00116.",
                    "raw": {"psa_id": "PSA-2026-00116", "revision": "1"}},
                    {"external_key": "PSA-2026-00117", "revision": "1", "cve_ids": (),
                     "published_at": "2026-11-27", "packages": ["pmg-api"], "fixed": [],
                     "product_match": False, "title": "Proxmox security advisory PSA-2026-00117",
                     "summary": "Official Proxmox security advisory PSA-2026-00117.",
                     "raw": {"psa_id": "PSA-2026-00117", "revision": "1"}},
                    {"external_key": "PSA-2026-00118", "revision": "1",
                     "cve_ids": ("CVE-2026-123458", "CVE-2026-123459"),
                     "published_at": "2026-11-28", "packages": ["pve-manager"],
                     "fixed": [{"package": "pve-manager", "fixed": "9.2.3"}],
                     "product_match": True, "title": "Multi-CVE Proxmox advisory",
                     "summary": "Official multi-CVE advisory.",
                     "raw": {"psa_id": "PSA-2026-00118", "revision": "1"}}], None)
        source = ProxmoxSource()
        self.sources["proxmox-ve"] = source
        self.repo.request_sync(("proxmox-ve",))
        result = self.service.sync_due_sources()["proxmox-ve"]
        self.assertEqual(result["status"], "healthy")
        self.assertEqual(result["records_seen"], 3)
        self.assertEqual(result["records_changed"], 3)
        advisories = self.repo.list_advisories(state_filter="all")
        self.assertEqual(len(advisories), 3)
        self.assertEqual(sum(row["product_ids"] == ["proxmox-ve"] for row in advisories), 2)
        db = self.repo.store.connect()
        try:
            row = db.execute("""SELECT package_name,version_fixed FROM affected_versions
                WHERE source_id='proxmox-ve' AND cve_id='CVE-2026-123456'
                AND status='affected'""").fetchone()
            ambiguous_fixes = db.execute("""SELECT count(*) FROM affected_versions
                WHERE source_id='proxmox-ve' AND cve_id IN ('CVE-2026-123458','CVE-2026-123459')
                AND status='affected'""").fetchone()[0]
        finally:
            db.close()
        self.assertEqual(tuple(row), ("libpve-access-control", "9.2.1"))
        self.assertEqual(ambiguous_fixes, 0)

    def test_proxmox_rate_limit_keeps_cursor_and_recovers(self):
        class ProxmoxSource:
            calls = 0
            @staticmethod
            def page_url(page):
                return f"https://forum.proxmox.com/threads/topic/page-{page}"
            def fetch_listing(self, _page):
                self.calls += 1
                if self.calls == 1:
                    raise FeedError("proxmox-ve", "http_429")
                return ([{"external_key": "PSA-2026-00120", "revision": "1",
                    "cve_ids": (), "published_at": "2026-11-29", "packages": ["pbs-manager"],
                    "fixed": [], "product_match": False, "title": "PBS advisory",
                    "summary": "Official Proxmox advisory.", "raw": {"psa_id": "PSA-2026-00120"}}], None)
        source = ProxmoxSource(); self.sources["proxmox-ve"] = source
        self.repo.request_sync(("proxmox-ve",))
        failed = self.service.sync_due_sources()["proxmox-ve"]
        self.assertEqual(failed["error_code"], "http_429")
        self.assertIsNone(self.repo.source_sync_states(("proxmox-ve",))["proxmox-ve"]["cursor"])
        self.now += timedelta(minutes=16)
        recovered = self.service.sync_due_sources()["proxmox-ve"]
        self.assertEqual(recovered["status"], "healthy")
        self.assertEqual(source.calls, 2)
        self.assertEqual(self.repo.source_sync_states(("proxmox-ve",))["proxmox-ve"]["cursor"], "0")

    def test_proxmox_revision_removes_stale_product_link_and_tombstones_old_fix(self):
        class ProxmoxSource:
            source_id = "proxmox-ve"
            def __init__(self): self.revision = 1
            @staticmethod
            def page_url(page): return f"https://forum.proxmox.com/threads/topic/page-{page}"
            def fetch_listing(self, _page):
                is_pve = self.revision == 1
                return ([{"external_key": "PSA-2026-00121", "revision": str(self.revision),
                    "cve_ids": ("CVE-2026-123457",), "published_at": "2026-11-29",
                    "packages": ["pve-manager"] if is_pve else ["proxmox-backup-manager"],
                    "fixed": ([{"package": "pve-manager", "fixed": "9.2.3"}] if is_pve else []),
                    "product_match": is_pve, "title": "PSA revision", "summary": "Official PSA.",
                    "raw": {"psa_id": "PSA-2026-00121", "revision": str(self.revision)}}], None)
        source = ProxmoxSource(); self.sources["proxmox-ve"] = source
        self.repo.request_sync(("proxmox-ve",)); self.service.sync_due_sources()
        self.assertEqual(self.repo.list_advisories(state_filter="all")[0]["product_ids"], ["proxmox-ve"])
        source.revision = 2
        self.repo.request_sync(("proxmox-ve",)); self.service.sync_due_sources()
        self.assertEqual(self.repo.list_advisories(state_filter="all")[0]["product_ids"], [])
        db = self.repo.store.connect()
        try:
            rows = db.execute("""SELECT status FROM affected_versions
                WHERE source_id='proxmox-ve' AND cve_id='CVE-2026-123457'
                ORDER BY observed_at DESC,assertion_id DESC""").fetchall()
        finally: db.close()
        self.assertEqual(rows[0]["status"], "withdrawn")
        self.assertIn("affected", [row["status"] for row in rows])

    def test_linux_cna_backfill_links_only_explicit_vendor_record_and_keeps_git_ranges_raw(self):
        cve_id = "CVE-2026-139281"
        self.repo.upsert_vulnerability(Vulnerability(cve_id), source_id="nvd", source_key=cve_id,
            raw={}, normalized={}, observed_at="2026-12-09T00:00:00Z")
        self.repo.save_affected_assertion(cve_id=cve_id, source_id="nvd", source_key="linux-cpe",
            package_ecosystem=None, package_name=None, release_name=None, status="affected",
            claim={"criteria": "cpe:2.3:o:linux:linux_kernel:*"}, product_id="linux-kernel")
        self.repo.record_source_result("nvd", status="healthy", duration_ms=1,
            cursor="nvd-live:2026-12-09T00:00:00Z", finished_at="2026-12-09T00:00:00Z")
        record = {"cveMetadata": {"cveId": cve_id, "datePublished": "2026-11-30T00:00:00Z"},
            "containers": {"cna": {"providerMetadata": {"shortName": "Linux"},
                "title": "Kernel security fix", "descriptions": [{"lang": "en", "value": "Issue details."}],
                "affected": [{"vendor": "Linux", "product": "Linux", "versions": [
                    {"version": "9fb9cbb1082d6b31fb45aa1a14432449a0df6cf1",
                     "lessThan": "c540c1de02e9bc08a9880cee39a4757ef23365c9",
                     "status": "affected", "versionType": "git"}]}]}}}
        class CVESource:
            def fetch(self, requested):
                self.requested = requested
                vuln = Vulnerability(requested, disclosed_at="2026-11-30T00:00:00Z")
                return vuln, record, {"summary": "Issue details."}, "https://raw.githubusercontent.com/CVEProject/cvelistV5/main/record.json"
        source = CVESource()
        self.sources["cve-program"] = source
        self.repo.request_sync(("linux-kernel",))
        result = self.service.sync_due_sources()["linux-kernel"]
        self.assertEqual(result["status"], "healthy")
        self.assertEqual(source.requested, cve_id)
        advisory = self.repo.list_advisories(state_filter="all")[0]
        self.assertEqual(advisory["product_ids"], ["linux-kernel"])
        self.assertEqual(advisory["cve_ids"], [cve_id])
        db = self.repo.store.connect()
        try:
            direct_claims = db.execute("""SELECT count(*) FROM affected_versions
                WHERE source_id='linux-kernel' AND cve_id=?""", (cve_id,)).fetchone()[0]
        finally:
            db.close()
        self.assertEqual(direct_claims, 0)

    def test_openssl_import_resumes_by_cve_and_uses_etag_for_completed_catalog(self):
        class OpenSSLSource:
            source_id = "openssl"
            def __init__(self):
                self.items = []
                for n in range(1, 42):
                    cve = f"CVE-2025-{15000+n}"
                    self.items.append({"external_key": cve, "cve_id": cve,
                        "title": "OpenSSL issue", "summary": "Issue summary: fixture",
                        "published_at": "2025-01-01", "severity": "moderate",
                        "affected_text": ["from 3.0.0 before 3.0.1"],
                        "affected": [{"introduced": "3.0.0", "end_excluding": "3.0.1",
                                      "raw": "from 3.0.0 before 3.0.1"}],
                        "raw": {"vendor_severity": "moderate"}})
                self.etag = '"openssl-v1"'
                self.last_modified = "Tue, 01 Jan 2025 00:00:00 GMT"
                self.calls = []
            def fetch_vulnerabilities(self, *, etag=None, last_modified=None):
                self.calls.append((etag, last_modified))
                return None if etag == self.etag else self.items

        source = OpenSSLSource()
        self.sources["openssl"] = source
        self.repo.request_sync(("openssl",))
        first = self.service.sync_due_sources()["openssl"]
        second = self.service.sync_due_sources()["openssl"]
        self.assertEqual((first["records_seen"], second["records_seen"]), (40, 1))
        self.repo.request_sync(("openssl",))
        third = self.service.sync_due_sources()["openssl"]
        self.assertEqual(third["records_seen"], 0)
        self.assertEqual(source.calls[-1][0], source.etag)
        db = self.repo.store.connect()
        try:
            self.assertEqual(db.execute("SELECT COUNT(*) FROM security_advisories WHERE source_id='openssl'").fetchone()[0], 41)
            self.assertEqual(db.execute("SELECT COUNT(*) FROM advisory_products WHERE source_id='openssl'").fetchone()[0], 41)
            row = db.execute("SELECT version_introduced,version_end_excluding FROM affected_versions WHERE source_id='openssl' LIMIT 1").fetchone()
            self.assertEqual(tuple(row), ("3.0.0", "3.0.1"))
        finally:
            db.close()

    def test_ubuntu_querybatch_paginates_and_late_cve_keeps_user_state(self):
        source = PaginatedUbuntu()
        self.sources["ubuntu"] = source
        self.repo.request_sync(("ubuntu",))
        first = self.service.sync_due_sources()
        self.assertEqual(first["ubuntu"]["records_seen"], 1)
        self.assertEqual(source.detail_calls, 1)
        from security_watcher.models import Advisory
        advisory_id = Advisory("ubuntu", "USN-1000-1", "temporary title").advisory_id
        self.repo.save_user_state("principal", advisory_id,
                                  {"is_favorite": True, "note": "Vigiar esta correção"})
        second = self.service.sync_due_sources()
        self.assertEqual(second["ubuntu"]["records_seen"], 1)
        self.assertEqual(source.assert_queries[0]["page_token"], "next")
        row = self.repo.list_advisories(subject_id="principal", state_filter="all")[0]
        self.assertEqual(row["advisory_id"], advisory_id)
        self.assertEqual(row["cve_ids"], ["CVE-2025-12345"])
        self.assertTrue(row["is_favorite"])
        self.assertEqual(row["note"], "Vigiar esta correção")
        db = self.repo.store.connect()
        try:
            product_rows = db.execute(
                "SELECT product_id FROM affected_versions WHERE cve_id='CVE-2025-12345' AND source_id='ubuntu'"
            ).fetchall()
            self.assertEqual(len(product_rows), 2)
        finally:
            db.close()

    def test_http_transport_only_accepts_fixed_https_hosts(self):
        self.assertEqual(_validate_url("https://services.nvd.nist.gov/rest/json", {"services.nvd.nist.gov"}),
                         "services.nvd.nist.gov")
        credential_url = "https://user" + chr(64) + "services.nvd.nist.gov/"
        for value in ("http://services.nvd.nist.gov/", "https://localhost/", credential_url):
            with self.assertRaises(FeedError):
                _validate_url(value, {"services.nvd.nist.gov"})

    def test_nvd_page_cursor_resumes_on_next_core_worker_tick(self):
        nvd = PaginatedNVD()
        self.sources["nvd"] = nvd
        self.repo.request_sync(("nvd",))
        first = self.service.sync_due_sources()
        self.assertEqual(first["nvd"]["records_seen"], 1)
        cursor = self.repo.source_sync_states(("nvd",))["nvd"]["cursor"]
        self.assertEqual(json.loads(cursor)["start_index"], 1)
        second = self.service.sync_due_sources()
        self.assertEqual(second["nvd"]["records_seen"], 1)
        self.assertEqual(nvd.offsets, [0, 1])
        cursor = json.loads(self.repo.source_sync_states(("nvd",))["nvd"]["cursor"])
        self.assertEqual(cursor["mode"], "nvd-backfill")
        self.assertEqual(cursor["start_index"], 0)


if __name__ == "__main__":
    unittest.main()
