from __future__ import annotations

import unittest

from ssl_manager.host_contracts import (
    parse_inventory_page,
    parse_origin_observation,
    probe_authorized_domain_origin,
    read_authorized_inventory,
)


def _item(**overrides):
    item = {
        "manager_id": "caddy",
        "manager_instance_ref": "mgr_opaque",
        "certificate_ref": "cert_opaque",
        "lineage_ref": None,
        "configured_names": ["lab.example.test", "www.lab.example.test"],
        "certificate_sans": ["lab.example.test", "www.lab.example.test"],
        "configuration_state": "active",
        "artifact_state": "present",
        "renewal": {"mode": "native_automatic", "state": "scheduled",
                    "next_attempt_at": None},
        "issuer": "Example ACME Staging",
        "not_before": "2026-01-01T00:00:00Z",
        "not_after": "2027-02-28T11:00:00Z",
        "fingerprint_sha256": "0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef",
        "chain_status": "unknown",
        "configured_binding_state": "matches_certificate",
        "source_observed_at": "2026-11-30T12:00:00Z",
    }
    item.update(overrides)
    return item


def _page(items):
    return {"schema_version": 1, "server_ref": "srv_opaque_from_registry",
            "observed_at": "2026-11-30T12:00:00Z", "next_cursor": None,
            "partial": False, "status": "complete", "items": items, "errors": []}


class InventoryContractTests(unittest.TestCase):
    def test_inventory_port_receives_only_scoped_refs_and_bounded_page(self):
        class Port:
            def __init__(self): self.calls = []
            def inventory(self, **kwargs):
                self.calls.append(kwargs)
                return _page([])

        port = Port()
        page = read_authorized_inventory(
            port, server_ref="srv_opaque_from_registry",
            authorized_domain_refs=("dom_a", "dom_b"), cursor="cursor-1", limit=100)
        self.assertEqual(page.items, ())
        self.assertEqual(port.calls, [{
            "server_ref": "srv_opaque_from_registry",
            "authorized_domain_refs": ("dom_a", "dom_b"),
            "cursor": "cursor-1", "limit": 100,
        }])
        with self.assertRaisesRegex(ValueError, "page limit"):
            read_authorized_inventory(
                port, server_ref="srv_opaque_from_registry",
                authorized_domain_refs=("dom_a",), limit=101)
        self.assertEqual(len(port.calls), 1)

    def test_inventory_port_is_fail_closed_when_capability_missing(self):
        with self.assertRaisesRegex(RuntimeError, "capability unavailable"):
            read_authorized_inventory(
                None, server_ref="srv_opaque_from_registry",
                authorized_domain_refs=("dom_a",))

    def test_parses_san_certificate_without_claiming_tenant_ownership(self):
        page = parse_inventory_page(_page([_item()]), expected_server_ref="srv_opaque_from_registry")
        item = page.items[0]
        self.assertEqual(item.certificate_sans, ("lab.example.test", "www.lab.example.test"))
        self.assertEqual(item.record.sans, ("www.lab.example.test",))
        self.assertFalse(item.record.ownership_confirmed)
        self.assertIsNone(item.record.account_id)
        self.assertTrue(item.record.auto_renewal)

    def test_configured_name_without_artifact_is_not_counted_as_certificate(self):
        configured_only = _item(
            certificate_ref=None,
            certificate_sans=[],
            artifact_state="absent",
            renewal={"mode": "native_automatic", "state": "not_applicable",
                     "next_attempt_at": None},
            issuer=None,
            not_before=None,
            not_after=None,
            fingerprint_sha256=None,
            chain_status="unknown",
            configured_binding_state="configured_only",
        )
        page = parse_inventory_page(_page([configured_only]), expected_server_ref="srv_opaque_from_registry")
        self.assertIsNone(page.items[0].record)
        self.assertEqual(page.items[0].configured_names, ("lab.example.test", "www.lab.example.test"))

    def test_wildcard_certificate_san_is_preserved_as_one_certificate(self):
        wildcard = _item(
            configured_names=["*.lab.example.test"],
            certificate_sans=["*.lab.example.test"],
        )
        page = parse_inventory_page(_page([wildcard]), expected_server_ref="srv_opaque_from_registry")
        self.assertEqual(page.items[0].certificate_sans, ("*.lab.example.test",))
        self.assertEqual(len(page.items), 1)

    def test_projected_items_do_not_claim_domain_refs_from_names(self):
        page = parse_inventory_page(
            _page([_item(configured_names=["*.example.test"],
                         certificate_sans=["*.example.test"])]),
            expected_server_ref="srv_opaque_from_registry",
            authorized_domain_refs=("domain_a",))
        self.assertEqual(page.items[0].domain_refs, ())

    def test_validity_and_chain_status_drive_operational_state(self):
        active = parse_inventory_page(_page([_item(chain_status="valid")]),
                                      expected_server_ref="srv_opaque_from_registry").items[0].record
        self.assertEqual(active.operational_state.value, "active")
        expired = _item(artifact_state="expired", chain_status="valid",
                        not_before="2025-01-01T00:00:00Z", not_after="2025-02-01T00:00:00Z")
        expired_record = parse_inventory_page(_page([expired]),
                                              expected_server_ref="srv_opaque_from_registry").items[0].record
        self.assertEqual(expired_record.operational_state.value, "expired")

    def test_scope_mismatch_and_path_like_references_fail_closed(self):
        with self.assertRaisesRegex(ValueError, "scope mismatch"):
            parse_inventory_page(_page([]), expected_server_ref="srv_other")
        with self.assertRaisesRegex(ValueError, "invalid certificate_ref"):
            parse_inventory_page(_page([_item(certificate_ref="/var/lib/caddy/cert.crt")]),
                                 expected_server_ref="srv_opaque_from_registry")

    def test_inventory_rejects_raw_certificate_material(self):
        with self.assertRaisesRegex(ValueError, "invalid certificate inventory item"):
            parse_inventory_page(
                _page([_item(certificate_pem=b"synthetic-pem-material")]),
                expected_server_ref="srv_opaque_from_registry")

    def test_projected_inventory_rejects_raw_certificate_material(self):
        with self.assertRaisesRegex(ValueError, "invalid certificate inventory item"):
            parse_inventory_page(
                _page([_item(certificate_pem=b"synthetic-pem-material")]),
                expected_server_ref="srv_opaque_from_registry")

    def test_projected_response_requires_explicit_status_and_error_mapping(self):
        raw = _page([])
        del raw["status"]
        with self.assertRaisesRegex(ValueError, "invalid certificate inventory response"):
            parse_inventory_page(raw, expected_server_ref="srv_opaque_from_registry")

    def test_projected_response_accepts_partial_errors_but_not_as_complete_scan(self):
        raw = _page([])
        raw.update(partial=True, status="partial", errors=[{"manager_id": "certbot", "code": "MANAGER_UNAVAILABLE"}])
        page = parse_inventory_page(raw, expected_server_ref="srv_opaque_from_registry")
        self.assertTrue(page.partial)

    def test_origin_observation_is_bound_to_authorized_domain_ref(self):
        raw = {"schema_version": 1, "domain_ref": "dom_opaque_from_registry",
               "server_ref": "srv_opaque_from_registry",
               "sni": "lab.example.test", "observed_at": "2026-11-30T12:01:00Z",
               "tls_handshake": "ok", "hostname_matches": True,
               "chain_status": "valid", "issuer": "Example Staging",
               "not_after": "2027-02-28T11:00:00Z",
               "fingerprint_sha256": "a" * 64}
        observation = parse_origin_observation(
            raw, expected_server_ref="srv_opaque_from_registry",
            expected_domain_ref="dom_opaque_from_registry")
        self.assertEqual(observation.domain_ref, "dom_opaque_from_registry")
        self.assertEqual(observation.fingerprint_sha256, "a" * 64)
        with self.assertRaisesRegex(ValueError, "domain scope mismatch"):
            parse_origin_observation(raw, expected_server_ref="srv_opaque_from_registry",
                                     expected_domain_ref="dom_other")
        with self.assertRaisesRegex(ValueError, "server scope mismatch"):
            parse_origin_observation(raw, expected_server_ref="srv_other",
                                     expected_domain_ref="dom_opaque_from_registry")

    def test_origin_probe_rejects_hostname_selector_and_fails_closed(self):
        raw = {"schema_version": 1, "domain_ref": "dom_opaque_from_registry",
               "server_ref": "srv_opaque_from_registry",
               "sni": "lab.example.test", "observed_at": "2026-11-30T12:01:00Z",
               "tls_handshake": "ok", "hostname_matches": True,
               "chain_status": "valid", "issuer": "Example Staging",
               "not_after": "2027-02-28T11:00:00Z",
               "fingerprint_sha256": "a" * 64}

        class Port:
            def __init__(self): self.calls = []
            def probe_origin(self, *, server_ref, domain_ref):
                self.calls.append((server_ref, domain_ref))
                return raw

        port = Port()
        observation = probe_authorized_domain_origin(
            port, server_ref="srv_opaque_from_registry", domain_ref="dom_opaque_from_registry")
        self.assertEqual(observation.sni, "lab.example.test")
        self.assertEqual(port.calls, [("srv_opaque_from_registry", "dom_opaque_from_registry")])
        with self.assertRaises(TypeError):
            probe_authorized_domain_origin(port, server_ref="srv_opaque_from_registry",
                                           hostname="lab.example.test")
        self.assertEqual(port.calls, [("srv_opaque_from_registry", "dom_opaque_from_registry")])
        with self.assertRaisesRegex(ValueError, "invalid domain_ref"):
            probe_authorized_domain_origin(port, server_ref="srv_opaque_from_registry",
                                           domain_ref="../lab.example.test")
        self.assertEqual(port.calls, [("srv_opaque_from_registry", "dom_opaque_from_registry")])
        with self.assertRaisesRegex(RuntimeError, "capability unavailable"):
            probe_authorized_domain_origin(None, server_ref="srv_opaque_from_registry",
                                           domain_ref="dom_opaque_from_registry")


if __name__ == "__main__":
    unittest.main()
