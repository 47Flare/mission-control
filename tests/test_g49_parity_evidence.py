"""G49 contracts for lossless HTTP indexing and scenario evidence."""
import unittest

from core.composition_parity import (
    compare_http_evidence,
    compare_route_baseline,
    functional_evidence_from_content,
)


class G49ParityEvidenceTests(unittest.TestCase):
    def test_duplicate_case_key_is_rejected_instead_of_overwritten(self):
        duplicate = self.case(status=404, endpoint=None, content=[])
        with self.assertRaisesRegex(ValueError, "duplicate HTTP evidence case key"):
            compare_http_evidence({"cases": [duplicate, dict(duplicate)]}, {"cases": []})

    def test_generic_content_marker_does_not_resolve_a_domain_scenario(self):
        before = self.case(status=404, endpoint=None, content=[],
                           authorization="not_mounted")
        after = self.case(status=200, content=["domain_a"], authorization="allow")
        row = compare_http_evidence({"cases": [before]}, {"cases": [after]})["cases"][0]
        self.assertNotEqual(row["result"], "resolved")
        self.assertEqual(row["http_content_result"], "functional_evidence_incomplete")
        self.assertEqual(row["functional_evidence_status"], "missing")

    def test_incident_resolution_requires_matching_id_status_and_timestamp(self):
        before = self.case(group="incident_read", path=INCIDENT_PATH,
                           status=404, endpoint=None, content=[],
                           authorization="not_mounted")
        complete = {
            "incident_id": INCIDENT_ID,
            "status": "RECOVERED",
            "confirmed_at": "2026-11-09T12:30:00+00:00",
        }
        after = self.case(group="incident_read", path=INCIDENT_PATH,
                          content=["domain_a"], functional_evidence=complete)
        row = compare_http_evidence({"cases": [before]}, {"cases": [after]})["cases"][0]
        self.assertEqual(row["result"], "resolved")
        self.assertEqual(row["http_content_result"], "functional_evidence_complete")

        wrong_id = dict(after, functional_evidence={**complete, "incident_id": "d" * 32})
        row = compare_http_evidence({"cases": [before]}, {"cases": [wrong_id]})["cases"][0]
        self.assertNotEqual(row["result"], "resolved")
        self.assertEqual(row["functional_evidence_status"], "missing:incident_id_match")

        missing_timestamp = dict(after, functional_evidence={
            **complete, "confirmed_at": "yesterday"})
        row = compare_http_evidence(
            {"cases": [before]}, {"cases": [missing_timestamp]})["cases"][0]
        self.assertEqual(row["functional_evidence_status"],
                         "missing:confirmed_at_format")

    def test_content_extractor_requires_markers_from_response_body(self):
        domain_html = (
            '<article><span>loja.example</span><time '
            'datetime="2026-11-09T12:00:00+00:00">09/11/2026</time>'
            '<strong>Disponível</strong></article>')
        self.assertEqual(functional_evidence_from_content(
            "domains_read", "/dashboard/domains", domain_html), {
                "domain": "loja.example", "status": "ok",
                "checked_at": "2026-11-09T12:00:00+00:00",
            })

        incident_html = (
            f'<article>{INCIDENT_ID}<strong>RECOVERED</strong>'
            '<time datetime="2026-11-09T12:30:00+00:00">'
            '2026-11-09T12:30:00+00:00</time></article>')
        self.assertEqual(functional_evidence_from_content(
            "incident_read", INCIDENT_PATH, incident_html), {
                "incident_id": INCIDENT_ID, "status": "RECOVERED",
                "confirmed_at": "2026-11-09T12:30:00+00:00",
            })

    def test_generic_url_and_attributes_are_not_identity_evidence(self):
        domain_html = (
            '<a href="https://loja.example">Abrir domínio</a>'
            '<div title="loja.example" data-code="loja.example">Sem domínio</div>'
            '<time datetime="2026-11-09T12:00:00+00:00">09/11/2026</time>'
            '<strong>Disponível</strong>')
        domain_evidence = functional_evidence_from_content(
            "domains_read", "/dashboard/domains", domain_html)
        self.assertNotIn("domain", domain_evidence)
        self.assertEqual(domain_evidence["status"], "ok")
        self.assertEqual(domain_evidence["checked_at"], "2026-11-09T12:00:00+00:00")

        incident_html = (
            f'<a href="/dashboard/incidents/{INCIDENT_ID}">Abrir incidente</a>'
            f'<div id="{INCIDENT_ID}" data-id="{INCIDENT_ID}" '
            f'title="{INCIDENT_ID}">Incidente</div>'
            '<strong>RECOVERED</strong>'
            '<time datetime="2026-11-09T12:30:00+00:00">Confirmado</time>')
        incident_evidence = functional_evidence_from_content(
            "incident_read", INCIDENT_PATH, incident_html)
        self.assertNotIn("incident_id", incident_evidence)
        self.assertEqual(incident_evidence["status"], "RECOVERED")
        self.assertEqual(incident_evidence["confirmed_at"], "2026-11-09T12:30:00+00:00")

    def test_specific_data_identity_markers_are_valid_evidence(self):
        domain_html = (
            '<article data-domain="loja.example"><time '
            'datetime="2026-11-09T12:00:00+00:00"></time>'
            '<strong>Available</strong></article>')
        self.assertEqual(functional_evidence_from_content(
            "domains_read", "/dashboard/domains", domain_html), {
                "domain": "loja.example", "status": "ok",
                "checked_at": "2026-11-09T12:00:00+00:00",
            })

        incident_html = (
            f'<article data-incident-id="{INCIDENT_ID}">'
            '<strong>RECOVERED</strong><time '
            'datetime="2026-11-09T12:30:00+00:00"></time></article>')
        self.assertEqual(functional_evidence_from_content(
            "incident_read", INCIDENT_PATH, incident_html), {
                "incident_id": INCIDENT_ID, "status": "RECOVERED",
                "confirmed_at": "2026-11-09T12:30:00+00:00",
            })

    def test_structural_authorization_csrf_and_effects_are_separate(self):
        before = self.case(group="quick_actions_csrf", status=403,
                           authorization="deny", csrf="rejected",
                           effects={"pins": []})
        after = self.case(group="quick_actions_csrf", status=303,
                          authorization="allow", csrf="accepted",
                          effects={"pins": ["/dashboard/tickets"]})
        row = compare_http_evidence({"cases": [before]}, {"cases": [after]})["cases"][0]
        self.assertEqual(row["structural_result"], "unchanged")
        self.assertEqual(row["authorization_result"], "changed")
        self.assertEqual(row["csrf_result"], "changed")
        self.assertEqual(row["effects_result"], "changed")
        self.assertEqual(row["http_status"], 303)
        self.assertEqual(row["authorization"], "allow")
        self.assertEqual(row["csrf"], "accepted")
        self.assertEqual(row["effects"], {"pins": ["/dashboard/tickets"]})

    def test_route_matrix_keeps_structural_presence_separate_from_http_evidence(self):
        legacy = {"routes": [{"path": "/dashboard/domains",
                              "endpoint": "legacy.domains",
                              "methods": ["GET"]}]}
        modular_before = {"routes": []}
        modular_after = {"routes": [{"path": "/dashboard/domains",
                                     "endpoint": "core.domains",
                                     "methods": ["GET"]}]}
        http = {"cases": [{
            "bootstrap": "modular", "profile": "admin", "method": "GET",
            "path": "/dashboard/domains", "probe": "read", "result": "resolved",
            "http_content_result": "functional_evidence_complete",
            "authorization_result": "unchanged", "csrf_result": "not_observed",
            "effects_result": "not_observed",
            "changes": {"status": {"after": 200}, "content": {"after": ["domain_a"]}},
        }]}
        row = compare_route_baseline(legacy, modular_before, legacy, modular_after,
                                    http_parity=http)["rows"][0]
        self.assertEqual(row["structural_result"], "present")
        self.assertEqual(row["http_content_result"], "functional_evidence_complete")
        self.assertEqual(row["authorization_result"], "unchanged")

    def test_route_matrix_does_not_trust_legacy_resolved_label_without_evidence(self):
        legacy = {"routes": [{"path": "/dashboard/domains",
                              "endpoint": "legacy.domains", "methods": ["GET"]}]}
        modular_before = {"routes": []}
        modular_after = {"routes": [{"path": "/dashboard/domains",
                                     "endpoint": "core.domains", "methods": ["GET"]}]}
        http = {"cases": [{
            "bootstrap": "modular", "profile": "admin", "method": "GET",
            "path": "/dashboard/domains", "probe": "read", "result": "resolved",
            "changes": {"status": {"after": 200},
                        "content": {"after": ["generic-marker"]}},
        }]}
        row = compare_route_baseline(legacy, modular_before, legacy, modular_after,
                                    http_parity=http)["rows"][0]
        self.assertEqual(row["structural_result"], "present")
        self.assertEqual(row["result"], "content_unverified")
        self.assertEqual(row["http_content_result"], "not_observed")

    @staticmethod
    def case(*, group="domains_read", path="/dashboard/domains", status=200,
             endpoint="domains", content=("domain_a",), authorization="allow",
             csrf="not_applicable", functional_evidence=None, effects=None):
        return {
            "bootstrap": "modular", "profile": "admin",
            "permissions": ["superadmin"], "context": "global",
            "services": "g49-synthetic", "method": "GET", "path": path,
            "probe": "read", "group": group, "status": status,
            "endpoint": endpoint, "content": list(content),
            "authorization": authorization, "csrf": csrf, "isolation": None,
            "navigation": [], "functional_evidence": functional_evidence,
            "effects": effects,
        }


INCIDENT_ID = "c" * 32
INCIDENT_PATH = "/dashboard/incidents/" + INCIDENT_ID


if __name__ == "__main__":
    unittest.main(verbosity=2)
