from __future__ import annotations

from datetime import datetime, timedelta, timezone
from contextlib import contextmanager
from io import BytesIO
import json
import os
import unittest
from urllib.error import HTTPError
from unittest.mock import patch
from urllib.request import ProxyHandler

from security_watcher.models import DEFAULT_PRODUCTS, Vulnerability
from security_watcher.repository import SecurityWatcherRepository
from security_watcher.sources.cve_program import record_path
from security_watcher.sources.debian import DebianSecurityTrackerSource
from security_watcher.sources.http import FeedError, JSONObjectStream, SafeHTTPClient, _validate_url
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

    def test_cve_program_record_path_uses_v5_year_bucket(self):
        self.assertTrue(record_path("CVE-2025-12345").endswith("/2025/12xxx/CVE-2025-12345.json"))

    def test_cve_program_enrichment_rotates_after_all_records_are_seen(self):
        class EnrichmentSource(FakeSource):
            def __init__(self):
                super().__init__("cve-program")
                self.requested = []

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
        self.repo.request_sync(("cve-program",))
        first = self.service.sync_due_sources()["cve-program"]
        self.assertEqual(first["records_seen"], 8)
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
        self.repo.request_sync(("cve-program",))
        self.now += timedelta(minutes=1)
        fourth = self.service.sync_due_sources()["cve-program"]
        self.assertEqual(fourth["records_seen"], 1)
        self.assertEqual(source.requested[-1], new_id)

    def test_cve_program_missing_record_is_checkpointed_and_does_not_repeat(self):
        source = MissingCVEProgram()
        self.sources["cve-program"] = source
        for value in ("CVE-2025-12345", "CVE-2025-12346"):
            self.repo.upsert_vulnerability(Vulnerability(value), source_id="nvd",
                                           source_key=value, raw={}, normalized={})
        self.repo.request_sync(("cve-program",))
        self.service.sync_due_sources()
        state = self.repo.source_sync_states(("cve-program",))["cve-program"]
        self.assertEqual(state["cursor"], "0")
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
        self.assertIsNone(state["force_requested_at"])
        self.assertFalse(state["cursor"].startswith("{"))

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
