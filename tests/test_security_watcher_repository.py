from __future__ import annotations

from contextlib import contextmanager
import sqlite3
import tempfile
from pathlib import Path
import unittest

from security_watcher.models import Advisory, DEFAULT_PRODUCTS, Vulnerability
from security_watcher.repository import SecurityWatcherRepository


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
        self.assertEqual(self.repo.migrate(), 1)

    def tearDown(self):
        self.temp.cleanup()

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

    def test_rejects_malformed_identifiers_and_non_https_external_url(self):
        with self.assertRaises(ValueError):
            Vulnerability("CVE-nope")
        with self.assertRaises(ValueError):
            Advisory("source", "notice-1", "Title", url="http://example.test")


if __name__ == "__main__":
    unittest.main()
