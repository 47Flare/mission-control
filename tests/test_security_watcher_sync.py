from __future__ import annotations

from datetime import datetime, timezone
import json
import unittest

from security_watcher.models import DEFAULT_PRODUCTS, Vulnerability
from security_watcher.repository import SecurityWatcherRepository
from security_watcher.sources.cve_program import record_path
from security_watcher.sources.http import FeedError, _validate_url
from security_watcher.sources.nvd import parse_nvd_record
from security_watcher.sources.ubuntu_osv import UbuntuOSVSource, _queries, cve_ids_from_osv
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

    def fetch(self, *args, **kwargs):
        if self.source_id == "debian":
            return {}, "etag-1", "https://security-tracker.debian.org/tracker/data/json"
        if self.source_id == "cisa-kev":
            raise FeedError(self.source_id, "network_unavailable")
        if self.source_id == "ubuntu":
            return []
        return {"catalog_version": "1", "entries": []}

    def fetch_batch(self, _ids):
        return []


class PaginatedNVD(FakeSource):
    def __init__(self):
        super().__init__("nvd")
        self.offsets = []

    def fetch_modified_page(self, _start, _end, *, start_index, api_key=None):
        self.offsets.append(start_index)
        cve = "CVE-2025-12345" if start_index == 0 else "CVE-2025-12346"
        vulnerability = Vulnerability(cve, source_modified_at="2026-12-09T00:00:00Z")
        return [(vulnerability, {"summary": "fixture", "cvss": [], "cpe_matches": []})], 2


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
                        ("nvd", "cve-program", "cisa-kev", "first-epss", "debian", "ubuntu")}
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

    def test_cve_program_record_path_uses_v5_year_bucket(self):
        self.assertTrue(record_path("CVE-2025-12345").endswith("/2025/12xxx/CVE-2025-12345.json"))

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
        self.assertFalse(self.repo.source_sync_states(("nvd",))["nvd"]["cursor"].startswith("{"))


if __name__ == "__main__":
    unittest.main()
