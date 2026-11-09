"""G48 comparison contracts for route groups and sanitized HTTP evidence."""
import json
import os
import unittest
from pathlib import Path

from core.composition_parity import (
    compare_compositions,
    compare_http_evidence,
    compare_route_baseline,
)


class G48ParityComparisonTests(unittest.TestCase):
    def test_shared_g47_snapshots_match_the_reported_52_route_rows_by_group(self):
        baseline_dir = os.environ.get("G48_BASELINE_DIR")
        root = (Path(baseline_dir) if baseline_dir else
                Path(__file__).resolve().parent / "fixtures")
        legacy_file = (root / "legacy.json" if baseline_dir else
                       root / "g48_g47_legacy_composition.json")
        modular_file = (root / "modular.json" if baseline_dir else
                        root / "g48_g47_modular_composition.json")
        left = json.loads(legacy_file.read_text(encoding="utf-8"))
        right = json.loads(modular_file.read_text(encoding="utf-8"))
        result = compare_compositions(left, right)

        self.assertEqual(len(result["route_matrix"]), 52)
        self.assertEqual(result["route_group_summary"], {
            "modular_test_harness": 20,
            "endpoint_alias": 6,
            "legacy_auth_routes": 12,
            "domains_read": 3,
            "domains_alerts": 2,
            "domains_recipients": 2,
            "incident_read": 3,
            "lab_logout_substitution": 2,
            "quick_actions_csrf": 2,
        })
        self.assertEqual(len(result["policies"]), 0)
        self.assertFalse(result["equal"])

        comparison = compare_route_baseline(left, right, left, right)
        self.assertEqual(comparison["summary"], {
            "intentional": 28, "real_gap": 22, "policy_review": 2,
        })

    def test_route_presence_does_not_claim_feature_resolution(self):
        baseline_dir = os.environ.get("G48_BASELINE_DIR")
        root = (Path(baseline_dir) if baseline_dir else
                Path(__file__).resolve().parent / "fixtures")
        legacy_file = (root / "legacy.json" if baseline_dir else
                       root / "g48_g47_legacy_composition.json")
        modular_file = (root / "modular.json" if baseline_dir else
                        root / "g48_g47_modular_composition.json")
        legacy = json.loads(legacy_file.read_text(encoding="utf-8"))
        modular = json.loads(modular_file.read_text(encoding="utf-8"))
        after_modular = json.loads(json.dumps(modular))
        after_modular["routes"].append({
            "path": "/dashboard/domains", "endpoint": "core_domains",
            "methods": ["GET", "HEAD", "OPTIONS"],
        })
        result = compare_route_baseline(legacy, modular, legacy, after_modular)
        rows = [row for row in result["rows"]
                if row["group"] == "domains_read"]
        self.assertEqual({row["result"] for row in rows}, {"content_unverified"})
        self.assertTrue(all(row["remaining_composition_difference"] for row in rows))

    def test_http_comparison_marks_feature_content_as_resolved(self):
        baseline = {"cases": [self.case(
            status=404, content=[], authorization="not_mounted")]}
        candidate = {"cases": [self.case(
            status=200, content=["synthetic-domain"], authorization="allow",
            functional_evidence={"domain": "synthetic.example", "status": "ok",
                                 "checked_at": "2026-11-09T12:00:00Z"})]}
        result = compare_http_evidence(baseline, candidate)
        self.assertEqual(result["cases"][0]["result"], "resolved")

    def test_http_comparison_reports_newly_enforced_authorization(self):
        baseline = {"cases": [self.case(
            status=404, endpoint=None, content=[], authorization="not_mounted")]}
        candidate = {"cases": [self.case(
            status=403, endpoint="legacy_monitoring.domains", content=[],
            authorization="deny")]}
        result = compare_http_evidence(baseline, candidate)
        self.assertEqual(result["cases"][0]["result"], "policy_enforced")

    def test_route_baseline_uses_http_content_for_resolution(self):
        legacy = {"routes": [{
            "path": "/dashboard/domains", "endpoint": "legacy.domains",
            "methods": ["GET", "HEAD", "OPTIONS"],
        }]}
        modular = {"routes": []}
        after_modular = {"routes": [{
            "path": "/dashboard/domains", "endpoint": "legacy_monitoring.domains",
            "methods": ["GET", "HEAD", "OPTIONS"],
        }]}
        http = {"cases": [
            {"bootstrap": "modular", "profile": "admin", "method": "GET",
             "path": "/dashboard/domains", "probe": "read", "result": "resolved",
             "http_content_result": "functional_evidence_complete",
             "changes": {"status": {"after": 200},
                         "content": {"after": ["domain_a"]}}},
            {"bootstrap": "modular", "profile": "admin", "method": "HEAD",
             "path": "/dashboard/domains", "probe": "read",
             "result": "method_mounted_unverified",
             "changes": {"status": {"after": 200}, "content": {"after": []}}},
        ]}
        result = compare_route_baseline(legacy, modular, legacy, after_modular,
                                        http_parity=http)
        domains = [row for row in result["rows"] if row["group"] == "domains_read"]
        self.assertEqual(len(domains), 3)
        self.assertEqual(next(row for row in domains if row["method"] == "GET")["result"],
                         "resolved")
        self.assertEqual(next(row for row in domains if row["method"] == "HEAD")["result"],
                         "method_mounted_unverified")
        self.assertEqual(next(row for row in domains if row["method"] == "OPTIONS")["result"],
                         "content_unverified")

    def test_http_comparison_separates_access_policy_and_csrf_changes(self):
        baseline = {"cases": [self.case(
            status=403, authorization="deny", csrf="rejected")]}
        candidate = {"cases": [self.case(
            status=400, authorization="deny", csrf="rejected")]}
        result = compare_http_evidence(baseline, candidate)
        self.assertEqual(result["cases"][0]["result"], "policy_response_difference")

        candidate["cases"][0]["csrf"] = "accepted"
        result = compare_http_evidence(baseline, candidate)
        self.assertEqual(result["cases"][0]["result"], "policy_divergence")

    def test_http_comparison_keeps_fixture_context_part_of_the_case_key(self):
        baseline = {"cases": [self.case(context="account-a") ]}
        candidate = {"cases": [self.case(context="account-b") ]}
        result = compare_http_evidence(baseline, candidate)
        self.assertEqual(len(result["cases"]), 2)
        self.assertEqual(result["summary"], {"not_verified": 2})

    def test_http_comparison_reports_unresolved_feature_and_excluded_harness(self):
        baseline = {"cases": [
            self.case(group="domains_read", status=404, content=[]),
            self.case(group="modular_test_harness", path="/__lab/callback",
                      status=303, content=["synthetic"], authorization="allow"),
        ]}
        candidate = {"cases": [
            self.case(group="domains_read", status=503, content=[]),
            self.case(group="modular_test_harness", path="/__lab/callback",
                      status=400, content=[], authorization="deny"),
        ]}
        result = compare_http_evidence(baseline, candidate)
        by_group = {case["group"]: case["result"] for case in result["cases"]}
        self.assertEqual(by_group["domains_read"], "real_gap")
        self.assertEqual(by_group["modular_test_harness"], "intentional_difference")

    @staticmethod
    def case(*, group="domains_read", bootstrap="modular", profile="admin",
             permissions=("superadmin",), context="global", services="g48-synthetic-v1",
             method="GET", path="/dashboard/domains", status=200,
             endpoint="domains", content=("domain-visible",),
             authorization="allow", csrf="not_applicable", isolation=None,
             navigation=(), functional_evidence=None, effects=None):
        return {
            "group": group, "bootstrap": bootstrap, "profile": profile,
            "permissions": list(permissions), "context": context,
            "services": services, "method": method, "path": path,
            "status": status, "endpoint": endpoint, "content": list(content),
            "authorization": authorization, "csrf": csrf,
            "isolation": isolation, "navigation": list(navigation),
            "functional_evidence": functional_evidence,
            "effects": effects,
        }


if __name__ == "__main__":
    unittest.main(verbosity=2)
