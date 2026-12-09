from __future__ import annotations

from contextlib import contextmanager
import sqlite3
import json
import tempfile
from pathlib import Path
import unittest

from security_watcher.models import Advisory, DEFAULT_PRODUCTS, Vulnerability
from security_watcher.repository import SecurityWatcherRepository
from security_watcher.schema import MIGRATIONS


class TemporaryPluginStore:
    def __init__(self, path):
        self.path = Path(path)

    def connect(self):
        db = sqlite3.connect(self.path, isolation_level=None)
        db.row_factory = sqlite3.Row
        db.execute("PRAGMA foreign_keys=ON")
        return db

    @contextmanager
    def transaction(self, mode="IMMEDIATE"):
        db = self.connect()
        db.execute(f"BEGIN {mode}")
        try:
            yield db
            db.commit()
        except Exception:
            db.rollback()
            raise
        finally:
            db.close()

    def migrate(self, migrations, *, target_version=None):
        target = max(migrations) if target_version is None else target_version
        db = self.connect()
        try:
            db.execute("BEGIN EXCLUSIVE")
            current = db.execute("PRAGMA user_version").fetchone()[0]
            for version in range(current + 1, target + 1):
                migrations[version](db)
                if not db.in_transaction:
                    raise AssertionError("migration ended its transaction")
                db.execute(f"PRAGMA user_version={version}")
            db.commit()
            return target
        except Exception:
            db.rollback()
            raise
        finally:
            db.close()


class SecurityWatcherRepositoryTests(unittest.TestCase):
    def setUp(self):
        self.temp = tempfile.TemporaryDirectory()
        self.store = TemporaryPluginStore(Path(self.temp.name) / "plugin.sqlite3")
        self.repo = SecurityWatcherRepository(self.store)
        self.assertEqual(self.repo.migrate(), 8)

    def tearDown(self):
        self.temp.cleanup()

    def test_linux_kernel_candidates_only_include_nvd_product_matches(self):
        self.repo.seed_products(DEFAULT_PRODUCTS)
        for cve, source in (("CVE-2026-12001", "nvd"), ("CVE-2026-12002", "debian")):
            self.repo.upsert_vulnerability(Vulnerability(cve), source_id=source, source_key=cve,
                raw={}, normalized={})
            self.repo.save_affected_assertion(cve_id=cve, source_id=source,
                source_key=f"{source}-linux", package_ecosystem=None, package_name=None,
                release_name=None, status="affected", claim={}, product_id="linux-kernel")
        self.assertEqual(self.repo.linux_kernel_cve_ids_after("", limit=9), ["CVE-2026-12001"])

    def test_import_queue_defers_missing_source_documents_until_retry_time(self):
        self.repo.stage_source_import_queue("ubuntu-usn", [{"advisory_id": "USN-9727-1"}],
            queued_at="2026-12-09T10:00:00Z")
        row = self.repo.source_import_queue_batch("ubuntu-usn", limit=1,
            not_before="2026-12-09T10:00:00Z")[0]
        self.repo.defer_source_import_queue_item("ubuntu-usn", row["external_key"],
            row["payload_sha256"], available_at="2026-12-09T10:15:00Z")
        self.assertEqual(self.repo.source_import_queue_count("ubuntu-usn"), 1)
        self.assertEqual(self.repo.source_import_queue_ready_count("ubuntu-usn",
            not_before="2026-12-09T10:14:59Z"), 0)
        self.assertEqual(self.repo.source_import_queue_batch("ubuntu-usn", limit=1,
            not_before="2026-12-09T10:14:59Z"), [])
        retried = self.repo.source_import_queue_batch("ubuntu-usn", limit=1,
            not_before="2026-12-09T10:15:00Z")[0]
        self.assertEqual(retried["attempt_count"], 1)
        self.assertEqual(retried["available_at"], "2026-12-09T10:15:00Z")

    def test_source_queue_snapshot_replacement_is_atomic_and_rejects_duplicate_ids(self):
        self.repo.replace_source_import_queue_snapshot("apache-httpd", [
            {"external_key": "CVE-2026-12001", "title": "old"},
        ], queued_at="2026-12-09T10:00:00Z")
        with self.assertRaises(ValueError):
            self.repo.replace_source_import_queue_snapshot("apache-httpd", [
                {"external_key": "CVE-2026-12002", "title": "new"},
                {"external_key": "CVE-2026-12002", "title": "duplicate"},
            ], queued_at="2026-12-09T11:00:00Z")
        rows = self.repo.source_import_queue_batch("apache-httpd", limit=10)
        self.assertEqual([row["external_key"] for row in rows], ["CVE-2026-12001"])

    def test_migration_seven_adds_advisory_source_state_without_losing_old_rows(self):
        legacy_store = TemporaryPluginStore(Path(self.temp.name) / "legacy-v5.sqlite3")
        legacy_store.migrate(MIGRATIONS, target_version=6)
        with legacy_store.transaction() as db:
            db.execute("""INSERT INTO security_advisories
                (advisory_id,source_id,external_key,title,first_imported_at,last_imported_at)
                VALUES ('legacy-advisory','apache-httpd','CVE-2025-12345','Legacy','t0','t0')""")
        legacy_repo = SecurityWatcherRepository(legacy_store)
        legacy_repo.stage_source_import_queue("ubuntu-usn", [{"advisory_id": "USN-9727-1"}],
            queued_at="2026-12-09T10:00:00Z")
        self.assertEqual(legacy_repo.migrate(), 8)
        row = legacy_repo.source_import_queue_batch("ubuntu-usn", limit=1)[0]
        self.assertEqual((row["attempt_count"], row["available_at"]), (0, ""))
        legacy_db = legacy_store.connect()
        try:
            status = legacy_db.execute("SELECT source_status FROM security_advisories WHERE advisory_id='legacy-advisory'").fetchone()[0]
        finally:
            legacy_db.close()
        self.assertEqual(status, "active")

    def test_upstream_advisory_index_queues_only_new_or_changed_blobs_atomically(self):
        rss = {"advisory_id": "USN-9727-1", "title": "RSS title",
            "url": "https://ubuntu.com/security/notices/USN-9727-1",
            "source_published_at": "2026-12-08T12:00:00Z"}
        self.repo.stage_source_import_queue("ubuntu-usn", [rss])
        first = {**rss, "blob_sha": "a" * 40}
        changed = {**first, "blob_sha": "b" * 40}
        self.assertEqual(self.repo.stage_source_advisory_index("ubuntu-usn", [first]), 1)
        self.assertEqual(self.repo.stage_source_advisory_index("ubuntu-usn", [first]), 0)
        queued = self.repo.source_import_queue_batch("ubuntu-usn", limit=1)[0]
        self.repo.complete_source_import_queue_item("ubuntu-usn", queued["external_key"],
            queued["payload_sha256"])
        self.repo.stage_source_import_queue("ubuntu-usn", [rss])
        # An RSS recheck can queue an already indexed notice after a prior import.
        # The unchanged index must attach its SHA before the detail is fetched.
        self.assertEqual(self.repo.stage_source_advisory_index("ubuntu-usn", [first]), 1)
        self.assertEqual(self.repo.stage_source_advisory_index("ubuntu-usn", [changed]), 1)
        queued = self.repo.source_import_queue_batch("ubuntu-usn", limit=1)
        payload = json.loads(queued[0]["payload_json"])
        self.assertEqual(payload["blob_sha"], "b" * 40)
        self.assertEqual((payload["title"], payload["source_published_at"]),
            ("RSS title", "2026-12-08T12:00:00Z"))
        with self.assertRaises(ValueError):
            self.repo.stage_source_advisory_index("ubuntu-usn", [
                {**first, "advisory_id": "USN-9727-2"},
                {**first, "advisory_id": "USN-9727-2"}])
        rows = self.query("SELECT external_key,upstream_sha FROM source_advisory_index")
        self.assertEqual([tuple(row) for row in rows], [("USN-9727-1", "b" * 40)])

    def query(self, sql, args=()):
        db = self.store.connect()
        try:
            return db.execute(sql, args).fetchall()
        finally:
            db.close()

    def test_seed_catalog_is_idempotent_and_contains_all_initial_products(self):
        self.repo.seed_products(DEFAULT_PRODUCTS)
        self.repo.seed_products(DEFAULT_PRODUCTS)
        products = self.query("SELECT product_id FROM products ORDER BY product_id")
        self.assertEqual(len(products), 14)
        self.assertTrue(self.query("SELECT identifier FROM product_identifiers WHERE product_id='debian'"))

    def test_product_mapping_changes_survive_reinitialization(self):
        self.repo.seed_products(DEFAULT_PRODUCTS)
        self.repo.update_product_mapping("debian", aliases=[{"alias": "Debian GNU/Linux", "source_id": "nvd"}],
                                         packages=[{"ecosystem": "debian", "package_name": "linux", "source_id": "debian"}],
                                         identifiers=[{"identifier_type": "cpe-prefix", "identifier": "debian:debian_linux", "source_id": "nvd"}])
        self.repo.seed_products(DEFAULT_PRODUCTS)
        packages = self.query("SELECT package_name FROM product_packages WHERE product_id='debian'")
        self.assertEqual([row["package_name"] for row in packages], ["linux"])

    def test_product_alias_map_respects_source_and_approved_catalog_aliases(self):
        self.repo.seed_products(DEFAULT_PRODUCTS)
        self.repo.update_product_mapping(
            "nginx", aliases=[{"alias": "Nginx Web Server", "source_id": "catalog"},
                             {"alias": "nginx.org", "source_id": "nvd"}],
            packages=[], identifiers=[])
        nvd = self.repo.product_alias_map("nvd")
        debian = self.repo.product_alias_map("debian")
        self.assertEqual(nvd["nginx.org"], "nginx")
        self.assertNotIn("nginx.org", debian)
        self.assertEqual(debian["nginx web server"], "nginx")

    def test_product_identifier_map_prefers_verified_collision_deterministically(self):
        self.repo.seed_products(DEFAULT_PRODUCTS)
        with self.store.transaction() as db:
            db.execute("""INSERT INTO product_identifiers
                (product_id,identifier_type,identifier,source_id,verified)
                VALUES ('apache-http-server','cpe-prefix','shared:product','nvd',0)""")
        self.repo.update_product_mapping(
            "openssl", aliases=[], packages=[], identifiers=[
                {"identifier_type": "cpe-prefix", "identifier": "shared:product", "source_id": "nvd"}
            ])
        mapping = self.repo.product_identifier_map()
        self.assertEqual(mapping["shared:product"], "openssl")

    def test_product_identifier_map_excludes_disabled_products(self):
        self.repo.seed_products(DEFAULT_PRODUCTS)
        with self.store.transaction() as db:
            db.execute("UPDATE products SET enabled=0 WHERE product_id='openssl'")
        self.assertNotIn("openssl:openssl", self.repo.product_identifier_map())

    def test_cve_program_delta_queue_is_candidate_only_idempotent_and_acknowledgeable(self):
        self.repo.upsert_vulnerability(Vulnerability("CVE-2025-12345"), source_id="nvd",
                                       source_key="CVE-2025-12345", raw={}, normalized={})
        candidates = [("CVE-2025-12345", "2026-12-09T00:00:00Z"),
                      ("CVE-2025-12346", "2026-12-09T00:01:00Z")]
        self.assertEqual(self.repo.enqueue_cve_program_candidates(candidates), 1)
        self.assertEqual(self.repo.enqueue_cve_program_candidates(candidates), 0)
        self.assertEqual(self.repo.cve_program_delta_count(), 1)
        self.assertEqual(self.repo.cve_program_delta_pending()[0]["cve_id"], "CVE-2025-12345")
        self.repo.complete_cve_program_delta("CVE-2025-12345")
        self.assertEqual(self.repo.cve_program_delta_count(), 0)

    def test_source_import_queue_is_durable_bounded_and_acknowledged_by_payload_hash(self):
        records = [{"advisory_id": f"DSA-{number}-1", "package": "openssl"}
                   for number in range(10)]
        self.assertEqual(self.repo.stage_source_import_queue("debian-dsa", records), 10)
        batch = self.repo.source_import_queue_batch("debian-dsa", limit=8)
        self.assertEqual(len(batch), 8)
        self.repo.complete_source_import_queue_item("debian-dsa", batch[0]["external_key"], "wrong")
        self.assertEqual(self.repo.source_import_queue_count("debian-dsa"), 10)
        self.repo.complete_source_import_queue_item("debian-dsa", batch[0]["external_key"],
                                                   batch[0]["payload_sha256"])
        self.assertEqual(self.repo.source_import_queue_count("debian-dsa"), 9)

    def test_distro_package_observations_also_match_the_distribution_product(self):
        self.repo.seed_products(DEFAULT_PRODUCTS)
        self.assertEqual(self.repo.product_package_ids("debian", "openssl"),
                         ["debian", "openssl"])
        self.assertEqual(self.repo.product_package_ids("ubuntu", "nginx"),
                         ["nginx", "ubuntu"])

    def test_canonical_vulnerability_is_separate_from_advisory(self):
        item = Vulnerability("cve-2025-12345", "2025-02-01T00:00:00Z")
        self.repo.upsert_vulnerability(item, source_id="cve-program", source_key=item.cve_id,
                                       raw={"cve": item.cve_id}, normalized={"state": "PUBLISHED"})
        self.assertEqual(len(self.query("SELECT cve_id FROM vulnerabilities")), 1)
        self.assertEqual(len(self.query("SELECT advisory_id FROM security_advisories")), 0)

    def test_late_cve_link_preserves_advisory_id_personal_state_and_history(self):
        first = Advisory("debian-dsa", "DSA-1234-1", "Security update", raw={"notice": "v1"})
        advisory_id = self.repo.upsert_advisory(first)
        self.repo.save_user_state("principal-opaque", advisory_id,
                                  {"is_favorite": True, "note": "Rever com prioridade"})
        updated = Advisory("debian-dsa", "DSA-1234-1", "Security update", raw={"notice": "v2"},
                           cve_ids=("CVE-2025-12345",))
        self.assertEqual(self.repo.upsert_advisory(updated), advisory_id)
        state = self.query("SELECT * FROM user_advisory_state WHERE advisory_id=?", (advisory_id,))[0]
        links = self.query("SELECT cve_id FROM advisory_vulnerabilities WHERE advisory_id=?", (advisory_id,))
        self.assertEqual(state["note"], "Rever com prioridade")
        self.assertEqual(state["is_favorite"], 1)
        self.assertEqual([row["cve_id"] for row in links], ["CVE-2025-12345"])
        self.assertEqual(len(self.query("SELECT history_id FROM user_advisory_history WHERE advisory_id=?", (advisory_id,))), 1)

    def test_personal_filter_is_applied_before_pagination(self):
        favorite = self.repo.upsert_advisory(Advisory("vendor", "A-1", "Favorite"))
        self.repo.upsert_advisory(Advisory("vendor", "A-2", "Ordinary"))
        self.repo.save_user_state("principal", favorite, {"is_favorite": True})
        rows = self.repo.list_advisories(limit=1, subject_id="principal", state_filter="favorite")
        self.assertEqual([row["title"] for row in rows], ["Favorite"])

    def test_advisory_and_vulnerability_relationship_is_many_to_many(self):
        self.repo.upsert_advisory(Advisory("vendor", "A-1", "One notice",
                                           cve_ids=("CVE-2025-12345", "CVE-2025-12346")))
        self.repo.upsert_advisory(Advisory("vendor", "A-2", "Another notice",
                                           cve_ids=("CVE-2025-12345",)))
        self.assertEqual(self.query("SELECT cve_id FROM advisory_vulnerabilities WHERE advisory_id=?",
                                    (Advisory("vendor", "A-1", "x").advisory_id,)).__len__(), 2)
        self.assertEqual(self.query("SELECT advisory_id FROM advisory_vulnerabilities WHERE cve_id=?",
                                    ("CVE-2025-12345",)).__len__(), 2)

    def test_product_link_keeps_advisory_without_cve_visible(self):
        self.repo.seed_products(DEFAULT_PRODUCTS)
        item = Advisory("opnsense", "GHSA-1234-abcd-efgh", "Firewall issue",
                        source_published_at="2026-12-08T12:08:00Z",
                        raw={"vendor_severity": "moderate"})
        aid = self.repo.upsert_advisory(item)
        self.repo.link_advisory_product(aid, "opnsense", "opnsense")
        row = next(item for item in self.repo.list_advisories(state_filter="all")
                   if item["advisory_id"] == aid)
        self.assertEqual(row["cve_ids"], [])
        self.assertEqual(row["product_ids"], ["opnsense"])
        self.assertEqual(self.repo.advisory_risk_details([aid])[aid]["vendor_severity"],
                         [{"source_id": "opnsense", "severity": "moderate"}])

    def test_inactive_source_advisory_tombstones_current_relations_but_preserves_personal_history(self):
        self.repo.seed_products(DEFAULT_PRODUCTS)
        item = Advisory("apache-httpd", "CVE-2025-12345", "Apache issue",
            cve_ids=("CVE-2025-12345",), raw={"vendor_severity": "critical"})
        aid = self.repo.upsert_advisory(item)
        self.repo.link_advisory_product(aid, "apache-http-server", "apache-httpd")
        self.repo.save_affected_assertions(source_id="apache-httpd",
            product_id="apache-http-server", source_key_prefix="CVE-2025-12345:",
            assertions=[{"cve_id": "CVE-2025-12345", "source_key": "CVE-2025-12345:fixed:2.4",
                         "release_name": "2.4", "fixed": "2.4.71", "claim": {"fixed": "2.4.71"}}],
            observed_at="2026-12-09T10:00:00Z")
        self.repo.save_user_state("principal-opaque", aid,
            {"is_favorite": True, "note": "Rever a alteração da fonte"})
        self.assertTrue(self.repo.mark_advisory_inactive("apache-httpd", "CVE-2025-12345",
            source_status="withdrawn", raw={"state": "absent_from_official_snapshot"},
            observed_at="2026-12-09T11:00:00Z"))
        self.repo.save_affected_assertions(source_id="apache-httpd",
            product_id="apache-http-server", source_key_prefix="CVE-2025-12345:",
            assertions=[], observed_at="2026-12-09T11:00:00Z")
        row = next(item for item in self.repo.list_advisories(state_filter="all")
                   if item["advisory_id"] == aid)
        state = self.query("SELECT * FROM user_advisory_state WHERE subject_id=? AND advisory_id=?",
                           ("principal-opaque", aid))[0]
        self.assertEqual(row["source_status"], "withdrawn")
        self.assertEqual((row["cve_ids"], row["product_ids"]), ([], []))
        self.assertNotIn(aid, {item["advisory_id"] for item in self.repo.list_advisories()})
        self.assertTrue(state["is_favorite"])
        self.assertEqual(state["note"], "Rever a alteração da fonte")
        self.assertEqual(len(self.query("SELECT history_id FROM user_advisory_history WHERE advisory_id=?", (aid,))), 1)
        self.assertEqual(self.repo.advisory_risk_details([aid])[aid]["fixed_versions"], [])

    def test_latest_vendor_version_claim_replaces_old_and_withdrawn_claims(self):
        self.repo.seed_products(DEFAULT_PRODUCTS)
        advisory = Advisory("nginx", "CVE-2025-12345", "Nginx issue",
                            cve_ids=("CVE-2025-12345",))
        aid = self.repo.upsert_advisory(advisory)
        old = {"cve_id": "CVE-2025-12345", "source_key": "CVE-2025-12345:fixed:1.30",
               "release_name": "1.30", "fixed": "1.30.3",
               "claim": {"fixed": "1.30.3"}}
        self.repo.save_affected_assertions(source_id="nginx", product_id="nginx",
            source_key_prefix="CVE-2025-12345:", assertions=[old], observed_at="2026-12-09T01:00:00Z")
        corrected = {**old, "fixed": "1.30.4", "claim": {"fixed": "1.30.4"}}
        self.repo.save_affected_assertions(source_id="nginx", product_id="nginx",
            source_key_prefix="CVE-2025-12345:", assertions=[corrected], observed_at="2026-12-09T02:00:00Z")
        rows = self.repo.advisory_risk_details([aid])[aid]["fixed_versions"]
        self.assertEqual([row["version_fixed"] for row in rows], ["1.30.4"])
        self.assertEqual(len(self.query("SELECT assertion_id FROM affected_versions")), 2)
        self.repo.save_affected_assertions(source_id="nginx", product_id="nginx",
            source_key_prefix="CVE-2025-12345:", assertions=[], observed_at="2026-12-09T03:00:00Z")
        self.assertEqual(self.repo.advisory_risk_details([aid])[aid]["fixed_versions"], [])
        self.assertEqual(len(self.query("SELECT assertion_id FROM affected_versions")), 3)
        self.repo.save_affected_assertions(source_id="nginx", product_id="nginx",
            source_key_prefix="CVE-2025-12345:", assertions=[corrected], observed_at="2026-12-09T04:00:00Z")
        self.assertEqual([row["version_fixed"] for row in
                          self.repo.advisory_risk_details([aid])[aid]["fixed_versions"]], ["1.30.4"])
        self.repo.save_affected_assertions(source_id="nginx", product_id="nginx",
            source_key_prefix="CVE-2025-12345:", assertions=[], observed_at="2026-12-09T05:00:00Z")
        self.assertEqual(self.repo.advisory_risk_details([aid])[aid]["fixed_versions"], [])

    def test_debian_batch_is_idempotent_and_preserves_personal_state(self):
        self.repo.seed_products(DEFAULT_PRODUCTS)
        vulnerability = Vulnerability("CVE-2025-12345", "2025-02-01T00:00:00Z")
        advisory = Advisory("debian", "openssl:CVE-2025-12345", "Debian tracker: openssl",
                            summary="fixture",
                            url="https://security-tracker.debian.org/tracker/CVE-2025-12345",
                            cve_ids=(vulnerability.cve_id,), raw={"package": "openssl"})
        record = {
            "vulnerability": vulnerability, "advisory": advisory,
            "package_name": "openssl", "package_data": {"releases": {
                "bookworm": {"status": "resolved", "fixed_version": "3.0.17-1"}}},
            "description": "fixture", "source_modified_at": "2026-12-09T00:00:00Z",
            "affected": [{"product_id": "openssl", "release_name": "bookworm",
                          "status": "resolved", "fixed_version": "3.0.17-1",
                          "claim": {"status": "resolved", "fixed_version": "3.0.17-1"}}],
        }
        self.repo.upsert_debian_batch([record])
        self.repo.save_user_state("principal-1", advisory.advisory_id,
                                  {"is_favorite": True, "note": "reviewed"})
        self.repo.upsert_debian_batch([record, record])
        self.assertEqual(len(self.query("SELECT cve_id FROM vulnerabilities")), 1)
        self.assertEqual(len(self.query("SELECT advisory_id FROM security_advisories")), 1)
        self.assertEqual(len(self.query("SELECT assertion_id FROM affected_versions")), 1)
        state = self.query("SELECT is_favorite,note FROM user_advisory_state WHERE subject_id='principal-1'")[0]
        self.assertEqual((state["is_favorite"], state["note"]), (1, "reviewed"))

    def test_debian_batch_rolls_back_all_rows_on_mid_batch_error(self):
        vulnerability = Vulnerability("CVE-2025-12345")
        advisory = Advisory("debian", "openssl:CVE-2025-12345", "Debian tracker",
                            cve_ids=(vulnerability.cve_id,), raw={"package": "openssl"})
        good = {"vulnerability": vulnerability, "advisory": advisory,
                "package_name": "openssl", "package_data": {"releases": {}},
                "affected": []}
        bad = {**good, "affected": [{"product_id": "openssl", "release_name": "bookworm",
                                    "status": "resolved", "claim": {"bad": float("nan")}}]}
        with self.assertRaises(ValueError):
            self.repo.upsert_debian_batch([good, bad])
        self.assertEqual(len(self.query("SELECT cve_id FROM vulnerabilities")), 0)
        self.assertEqual(len(self.query("SELECT advisory_id FROM security_advisories")), 0)

    def test_affected_assertions_preserve_exclusive_version_bounds_and_package_identity(self):
        self.repo.seed_products(DEFAULT_PRODUCTS)
        for package in ("openssl", "libssl3"):
            self.repo.save_affected_assertion(
                cve_id="CVE-2025-12345", source_id="ubuntu", source_key="USN-1",
                package_ecosystem="ubuntu", package_name=package, release_name="24.04:LTS",
                status="affected", introduced="1.0", start_excluding="1.1",
                last_affected="2.0", end_excluding="2.1", product_id="openssl",
                claim={"package": package})
        rows = self.query("""SELECT package_name,version_introduced,version_start_excluding,
            version_last_affected,version_end_excluding FROM affected_versions
            WHERE cve_id='CVE-2025-12345' ORDER BY package_name""")
        self.assertEqual(len(rows), 2)
        self.assertEqual(rows[0]["version_start_excluding"], "1.1")
        self.assertEqual(rows[0]["version_end_excluding"], "2.1")

    def test_cvss_observation_preserves_severity_and_vector(self):
        self.repo.save_score("CVE-2025-12345", source_id="nvd", kind="CVSS",
                             score_date="2025-02-01", score=8.1,
                             severity="HIGH", version="NVD:3.1",
                             vector="CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H")
        row = self.query("SELECT score_value,severity,vector FROM score_observations")[0]
        self.assertEqual((row["score_value"], row["severity"]), (8.1, "HIGH"))
        self.assertTrue(row["vector"].startswith("CVSS:3.1/"))

    def test_advisory_risk_details_join_cvss_epss_kev_and_fixes(self):
        advisory_id = self.repo.upsert_advisory(Advisory(
            "debian", "DSA-1", "Notice", cve_ids=("CVE-2025-12345",)))
        self.repo.save_score("CVE-2025-12345", source_id="nvd", kind="CVSS",
                             score_date="2025-02-01", score=8.1, severity="HIGH")
        self.repo.save_score("CVE-2025-12345", source_id="first-epss", kind="EPSS",
                             score_date="2025-02-02", score=0.4, percentile=0.9)
        self.repo.save_kev({"cve_id": "CVE-2025-12345", "date_added": "2025-02-03",
                            "required_action": "patch"})
        self.repo.save_affected_assertion(cve_id="CVE-2025-12345", source_id="debian",
                                          source_key="openssl", package_ecosystem="debian",
                                          package_name="openssl", release_name="bookworm",
                                          status="resolved", fixed="3.0.17-1")
        detail = self.repo.advisory_risk_details([advisory_id])[advisory_id]
        self.assertEqual({row["score_kind"] for row in detail["scores"]}, {"CVSS", "EPSS"})
        self.assertEqual(len(detail["exploited"]), 1)
        self.assertEqual(detail["fixed_versions"][0]["version_fixed"], "3.0.17-1")

    def test_missing_source_cursor_skips_enriched_ids(self):
        for value in ("CVE-2025-12345", "CVE-2025-12346", "CVE-2025-12347"):
            self.repo.upsert_vulnerability(Vulnerability(value), source_id="nvd",
                                           source_key=value, raw={}, normalized={})
        self.repo.upsert_vulnerability(Vulnerability("CVE-2025-12345"), source_id="cve-program",
                                       source_key="CVE-2025-12345", raw={}, normalized={})
        self.assertEqual(self.repo.vulnerability_ids_missing_source(
            "cve-program", limit=1, after_cve_id="CVE-2025-12345"), ["CVE-2025-12346"])

    def test_rejects_malformed_identifiers_and_non_https_external_url(self):
        with self.assertRaises(ValueError):
            Vulnerability("CVE-nope")
        with self.assertRaises(ValueError):
            Advisory("source", "notice-1", "Title", url="http://example.test")


if __name__ == "__main__":
    unittest.main()
