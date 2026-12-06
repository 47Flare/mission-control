from __future__ import annotations

import json
import hashlib
import sqlite3
import socket
import ssl
import tempfile
import unittest
from datetime import datetime, timedelta, timezone
from pathlib import Path

from ssl_manager.adapters import CaddyAdapter, CertbotAdapter, hostname_matches, parse_public_certificate_pem
from ssl_manager.diagnostics import DnsSnapshot, certificate_diagnostics, compare_public_and_expected, diagnose_acme_failure, diagnose_dns, diagnose_management_conflict, eligibility_state, issuance_readiness, resolve_dns_snapshot, resolve_dns_snapshot_authorized
from ssl_manager.models import CertificateRecord, ManagerKind, OperationalState, Severity, filter_inventory
from ssl_manager.probes import probe_public_tls
from ssl_manager.workflow import OperationKind, OperationQueue, OperationStatus, certificate_set_key, reconcile_observations, transition_certificate_state
from ssl_manager.repository import CertificateRepository


class AdapterTests(unittest.TestCase):
    def test_certbot_metadata_is_public_and_unowned(self):
        with tempfile.TemporaryDirectory() as directory:
            path = Path(directory) / "certbot.json"
            path.write_text(json.dumps({"certificates": [{
                "primary_name": "Example.COM.",
                "sans": ["www.example.com", "invalid host"],
                "issuer": "Example CA",
                "expires_at": "2027-01-01T00:00:00Z",
                "fingerprint_sha256": "aa:" * 31 + "aa",
                "auto_renewal": True,
            }]}), encoding="utf-8")
            records = CertbotAdapter(path).discover()
        self.assertEqual(len(records), 1)
        record = records[0]
        self.assertEqual(record.primary_name, "example.com")
        self.assertEqual(record.sans, ("www.example.com",))
        self.assertFalse(record.ownership_confirmed)
        self.assertIsNone(record.account_id)
        self.assertEqual(record.manager, ManagerKind.CERTBOT)
        self.assertNotIn("private", json.dumps(record.public_metadata()).lower())

    def test_certbot_rejects_secret_bearing_metadata(self):
        with tempfile.TemporaryDirectory() as directory:
            path = Path(directory) / "certbot.json"
            path.write_text(json.dumps({"certificates": [{"private" + "_key": "fixture-marker"}]}), encoding="utf-8")
            with self.assertRaisesRegex(ValueError, "forbidden secret"):
                CertbotAdapter(path).discover()

    def test_caddy_discovers_only_valid_host_matchers(self):
        with tempfile.TemporaryDirectory() as directory:
            path = Path(directory) / "caddy.json"
            path.write_text(json.dumps({"apps": {"http": {"servers": {
                "srv0": {"routes": [{"match": [{"host": ["example.com", "*.example.net", "bad host"]}]}]}
            }}}}), encoding="utf-8")
            records = CaddyAdapter(path).discover()
        self.assertEqual([r.primary_name for r in records], ["*.example.net", "example.com"])
        self.assertTrue(all(r.manager is ManagerKind.CADDY for r in records))

    def test_caddy_snapshot_uses_tls_automation_subjects_for_native_renewal(self):
        snapshot = {"apps": {"tls": {"automation": {"policies": [{
            "subjects": ["core.47flare.com", "47flare.com", "invalid name"],
            "issuers": [{"module": "acme"}],
        }]}}}}
        records = CaddyAdapter.discover_config(snapshot)
        self.assertEqual([r.primary_name for r in records], ["47flare.com", "core.47flare.com"])
        self.assertTrue(all(r.auto_renewal is True for r in records))
        self.assertTrue(all(r.manager is ManagerKind.CADDY for r in records))
        self.assertTrue(all(r.operational_state is OperationalState.AWAITING_DIAGNOSIS for r in records))

    def test_caddy_host_matchers_are_not_misclassified_as_automation_subjects(self):
        snapshot = {"apps": {"http": {"servers": {"srv0": {"routes": [
            {"match": [{"host": ["example.com"]}]}
        ]}}}, "tls": {"automation": {"policies": [{
            "subjects": ["other.example.com"], "issuers": [{"module": "internal"}]
        }]}}}}
        records = CaddyAdapter.discover_config(snapshot)
        by_name = {r.primary_name: r for r in records}
        self.assertIsNone(by_name["example.com"].auto_renewal)
        self.assertIs(by_name["other.example.com"].auto_renewal, True)

    def test_caddy_config_snapshot_must_be_an_object(self):
        with self.assertRaisesRegex(ValueError, "must be an object"):
            CaddyAdapter.discover_config(["not", "config"])

    def test_caddy_config_snapshot_enforces_size_and_nesting_limits(self):
        with self.assertRaisesRegex(ValueError, "size limit"):
            CaddyAdapter.discover_config({"unused": "x" * (2 * 1024 * 1024)})
        nested = {"leaf": "example.com"}
        for _ in range(65):
            nested = {"nested": nested}
        with self.assertRaisesRegex(ValueError, "nesting limit"):
            CaddyAdapter.discover_config(nested)

    def test_mutating_operations_fail_closed(self):
        with tempfile.TemporaryDirectory() as directory:
            adapter = CertbotAdapter(Path(directory) / "empty.json")
            with self.assertRaisesRegex(RuntimeError, "authorized server-operation"):
                adapter.request_issue(("example.com",))
            with self.assertRaisesRegex(RuntimeError, "authorized server-operation"):
                adapter.request_renewal("example.com")

    def test_wildcard_matches_only_one_label(self):
        self.assertTrue(hostname_matches("www.example.com", ("*.example.com",)))
        self.assertFalse(hostname_matches("a.b.example.com", ("*.example.com",)))
        self.assertTrue(hostname_matches("EXAMPLE.com.", ("example.com",)))

    def test_domain_normalization_supports_idna_and_rejects_single_label(self):
        from ssl_manager.adapters import _safe_name
        self.assertEqual(_safe_name("t\u00e4st.example"), "xn--tst-qla.example")
        self.assertIsNone(_safe_name("localhost"))

    def test_certificate_pem_parser_rejects_keys_and_requires_public_parser(self):
        key_blob = b"-----BEGIN " + b"PRIVATE KEY" + b"-----\ninvalid\n-----END " + b"PRIVATE KEY" + b"-----"
        with self.assertRaisesRegex(ValueError, "certificate material only"):
            parse_public_certificate_pem(key_blob, source="fixture", parser=lambda _der: {})
        cert_blob = b"-----BEGIN CERTIFICATE-----\nMAA=\n-----END CERTIFICATE-----"
        with self.assertRaisesRegex(TypeError, "in-memory X.509 parser"):
            parse_public_certificate_pem(cert_blob, source="fixture", parser=None)


class DiagnosticTests(unittest.TestCase):
    def test_authorized_dns_provider_returns_full_bounded_snapshot(self):
        class Resolver:
            def inspect_dns(self, *, hostname, ca_issuer=None):
                self.hostname = hostname
                self.issuer = ca_issuer
                return {
                    "a_records": ["203.0.113.10"],
                    "aaaa_records": ["2001:db8::10"],
                    "cname_chain": ["edge.example.net"],
                    "cname_valid": True,
                    "caa_records": [{"tag": "issue", "value": "letsencrypt.org"}],
                    "caa_authorized": True,
                    "dnssec_valid": True,
                    "dnssec_evidence": "secure",
                    "propagated": True,
                    "proxy_provider": "cloudflare",
                }
        resolver = Resolver()
        snapshot = resolve_dns_snapshot_authorized("Example.COM.", resolver, ca_issuer="letsencrypt.org")
        self.assertEqual(resolver.hostname, "example.com")
        self.assertEqual(snapshot.a_records, ("203.0.113.10",))
        self.assertEqual(snapshot.aaaa_records, ("2001:db8::10",))
        self.assertEqual(snapshot.cname_chain, ("edge.example.net",))
        self.assertEqual(snapshot.caa_records, (("issue", "letsencrypt.org"),))
        self.assertTrue(snapshot.dnssec_valid)
        self.assertEqual(snapshot.proxy_provider, "cloudflare")
        self.assertEqual(diagnose_dns(snapshot), ())

    def test_authorized_dns_provider_rejects_invalid_addresses_and_caa(self):
        class Resolver:
            def __init__(self, evidence): self.evidence = evidence
            def inspect_dns(self, **_kwargs): return self.evidence
        with self.assertRaisesRegex(ValueError, "invalid address"):
            resolve_dns_snapshot_authorized("example.com", Resolver({"a_records": ["not-an-ip"]}))
        with self.assertRaisesRegex(ValueError, "invalid CAA tag"):
            resolve_dns_snapshot_authorized("example.com", Resolver({
                "caa_records": [{"tag": "private", "value": "secret"}]}))

    def test_cloudflare_proxy_is_not_an_error(self):
        result = diagnose_dns(DnsSnapshot(
            a_records=("104.16.0.1",), proxy_provider="cloudflare", propagated=True,
        ))
        self.assertEqual(result, ())

    def test_no_hosting_does_not_become_issuable(self):
        self.assertEqual(eligibility_state(active_hosting=False, authorized_server=False), OperationalState.AWAITING_HOSTING)
        self.assertEqual(eligibility_state(active_hosting=True, authorized_server=False), OperationalState.AWAITING_HOSTING)

    def test_confirmed_address_mismatch_has_stable_code(self):
        results = diagnose_dns(DnsSnapshot(
            a_records=("203.0.113.10",), expected_addresses=("198.51.100.2",),
        ))
        self.assertEqual([item.code for item in results], ["DNS_ADDRESS_MISMATCH"])
        self.assertTrue(results[0].conclusive)
        self.assertEqual(results[0].severity, Severity.ERROR)

    def test_mixed_expected_and_unexpected_addresses_still_report_mismatch(self):
        results = diagnose_dns(DnsSnapshot(
            a_records=("198.51.100.2", "203.0.113.7"),
            expected_addresses=("198.51.100.2",),
        ))
        self.assertEqual([item.code for item in results], ["DNS_ADDRESS_MISMATCH"])
        self.assertEqual(results[0].evidence["unexpected_count"], 1)

    def test_known_proxy_addresses_are_not_compared_to_origin_targets(self):
        results = diagnose_dns(DnsSnapshot(
            a_records=("104.16.0.1", "104.16.0.2"),
            expected_addresses=("198.51.100.2",), proxy_provider="cloudflare",
        ))
        self.assertNotIn("DNS_ADDRESS_MISMATCH", {item.code for item in results})

    def test_unknown_dns_evidence_is_not_presented_as_a_cause(self):
        results = diagnose_dns(DnsSnapshot(caa_authorized=None, dnssec_valid=None, propagated=None))
        self.assertEqual(results, ())

    def test_dnssec_ad_false_without_qualified_status_is_indeterminate(self):
        class Resolver:
            def inspect_dns(self, **_kwargs):
                return {"a_records": ["203.0.113.10"], "dnssec_valid": False,
                        "dnssec_evidence": "indeterminate"}
        snapshot = resolve_dns_snapshot_authorized("example.com", Resolver())
        self.assertIsNone(snapshot.dnssec_valid)
        self.assertEqual(diagnose_dns(snapshot), ())

    def test_dnssec_bogus_is_error_but_unsigned_is_informational(self):
        bogus = DnsSnapshot(dnssec_valid=False, dnssec_evidence="bogus")
        insecure = DnsSnapshot(dnssec_evidence="insecure")
        self.assertEqual(diagnose_dns(bogus)[0].code, "DNSSEC_INVALID")
        unsigned = diagnose_dns(insecure)
        self.assertEqual(unsigned[0].code, "DNSSEC_UNSIGNED")
        self.assertEqual(unsigned[0].severity, Severity.INFO)

    def test_confirmed_empty_dns_and_resolver_error_are_distinct(self):
        empty = diagnose_dns(DnsSnapshot(queried=True))
        failure = diagnose_dns(DnsSnapshot(resolution_error="SERVFAIL"))
        self.assertEqual(empty[0].code, "DNS_NO_RECORDS")
        self.assertEqual(failure[0].code, "DNS_RESOLUTION_FAILED")

    def test_dns_snapshot_classifies_a_and_aaaa_separately_and_leaves_advanced_checks_unknown(self):
        original = socket.getaddrinfo
        socket.getaddrinfo = lambda *_args, **_kwargs: [
            (socket.AF_INET, socket.SOCK_STREAM, 6, "", ("203.0.113.9", 0)),
            (socket.AF_INET6, socket.SOCK_STREAM, 6, "", ("2001:db8::9", 0, 0, 0)),
        ]
        try:
            snapshot = resolve_dns_snapshot("example.com")
        finally:
            socket.getaddrinfo = original
        self.assertEqual(snapshot.a_records, ("203.0.113.9",))
        self.assertEqual(snapshot.aaaa_records, ("2001:db8::9",))
        self.assertIsNone(snapshot.dnssec_valid)
        self.assertIsNone(snapshot.caa_authorized)

    def test_cname_loop_is_stable_diagnostic(self):
        result = diagnose_dns(DnsSnapshot(cname_chain=("a.example", "b.example"), cname_loop=True))
        self.assertIn("DNS_CNAME_LOOP", {item.code for item in result})

    def test_expired_and_hostname_mismatch_are_separate(self):
        record = CertificateRecord(
            primary_name="other.example", expires_at=datetime.now(timezone.utc) - timedelta(days=1),
            chain_trusted=False,
        )
        results = certificate_diagnostics(record, expected_hostname="example.com")
        self.assertEqual({d.code for d in results}, {
            "TLS_HOSTNAME_MISMATCH", "TLS_CERTIFICATE_EXPIRED", "TLS_CHAIN_UNTRUSTED",
        })

    def test_expiry_alert_thresholds_are_distinct(self):
        for days, expected in ((30, "TLS_EXPIRY_T30"), (14, "TLS_EXPIRY_T14"),
                               (7, "TLS_EXPIRY_T7"), (3, "TLS_EXPIRY_T3"),
                               (1, "TLS_EXPIRY_T1")):
            record = CertificateRecord(primary_name="example.com",
                expires_at=datetime.now(timezone.utc) + timedelta(days=days))
            self.assertEqual(certificate_diagnostics(record)[0].code, expected)

    def test_wildcard_hostname_and_chain_unknown_diagnostic(self):
        record = CertificateRecord(primary_name="*.example.com", chain_trusted=None)
        diagnostics = certificate_diagnostics(record, expected_hostname="www.example.com")
        self.assertNotIn("TLS_HOSTNAME_MISMATCH", {item.code for item in diagnostics})
        self.assertIn("TLS_CHAIN_UNVERIFIED", {item.code for item in diagnostics})

    def test_public_certificate_from_different_service_is_reported(self):
        record = CertificateRecord(primary_name="other.example", sans=("other.example",), source="public-cdn")
        diagnostics = compare_public_and_expected(record, expected_fingerprint="0" * 64,
                                                   expected_names=("example.com",))
        self.assertEqual({item.code for item in diagnostics}, {
            "TLS_PUBLIC_CERTIFICATE_MISMATCH", "TLS_PUBLIC_SERVICE_MISMATCH",
        })


class CoreContractTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        try:
            import flask  # noqa: F401
        except ImportError:
            raise unittest.SkipTest("optional Flask dependency is required for Core contract tests")

    def test_enabled_plugin_uses_core_authorization_and_csrf(self):
        import sys
        from pathlib import Path

        repository = Path(__file__).resolve().parents[4]
        sys.path.insert(0, str(repository))
        try:
            from core.app import create_core_app
            from core.contracts import AuthorizationDecision, CoreServices, Identity
            from core.plugin_registry import manifest_from_mapping
            from core.plugins import PluginSource
            from ssl_manager import create_plugin
            import tempfile
            manifest = manifest_from_mapping(json.loads(
                (Path(__file__).resolve().parents[1] / "ssl_manager" / "manifest.json").read_text(encoding="utf-8")))

            class Host:
                def __init__(self):
                    self.permissions = []

                def current_identity(self):
                    return Identity("synthetic-user", "synthetic-account", "client")

                def authorize(self, request):
                    self.permissions.append(request.permission)
                    return AuthorizationDecision(True)

                def emit(self, *_args, **_kwargs):
                    return None

            host = Host()
            app = create_core_app(
                secret_key="synthetic-ssl-manager-core-contract-key",
                services=CoreServices(identity=host, authorization=host, audit=host),
                sources=(PluginSource(manifest, create_plugin),),
                trusted_plugins={"ssl-manager"}, enabled_plugins={"ssl-manager"},
            )
            from flask import Blueprint
            from core.contracts import PluginManifest
            from core.plugins import PluginSource

            class CsrfPlugin:
                def register(self, context):
                    bp = Blueprint("csrf_probe", __name__)
                    bp.add_url_rule("/csrf-probe", "mutate", lambda: "mutated", methods=["POST"])
                    context.add_blueprint(bp, policies={"mutate": {"POST": "csrf-probe:manage"}})

                def initialize(self, _context): pass
                def shutdown(self, _context): pass

            csrf_manifest = PluginManifest(name="csrf-probe", version="0.1.0",
                entrypoint="csrf_probe:create_plugin", permissions=("csrf-probe:manage",))
            client = app.test_client()
            csrf_app = create_core_app(
                secret_key="synthetic-ssl-manager-core-contract-key",
                services=CoreServices(identity=host, authorization=host, audit=host),
                sources=(PluginSource(manifest, create_plugin),
                         PluginSource(csrf_manifest, lambda: CsrfPlugin())),
                trusted_plugins={"ssl-manager", "csrf-probe"},
                enabled_plugins={"ssl-manager", "csrf-probe"},
            )
            self.assertEqual(csrf_app.test_client().post("/csrf-probe").status_code, 400)
            response = client.get("/ssl-manager")
            self.assertEqual(response.status_code, 200)
            self.assertIn(b"Gestor de certificados SSL", response.data)
            self.assertIn("ssl-manager:view", host.permissions)
            self.assertEqual(client.post("/ssl-manager").status_code, 405)
            # The central Core CSRF guard applies to every non-safe request.
        finally:
            sys.path.remove(str(repository))

    def test_dns_diagnostics_route_uses_core_domain_ref_capability(self):
        import sys
        from pathlib import Path
        from types import SimpleNamespace
        from flask import Flask

        repository = Path(__file__).resolve().parents[4]
        sys.path.insert(0, str(repository))
        try:
            from ssl_manager.plugin import SslManagerPlugin

            domain_ref = "res_" + "a" * 32

            class Resources:
                def __init__(self):
                    self.calls = []
                    self.relation_calls = 0
                    self.detach_during_lookup = False
                    self.hosting = SimpleNamespace(
                        id="res_" + "b" * 32, type="hosting", revision=2)
                def get(self, ref, *, permission):
                    self.calls.append((ref, permission))
                    if ref != domain_ref: return None
                    return SimpleNamespace(id=ref, type="domain", revision=1)
                def related(self, ref, relation_type, *, permission):
                    self.calls.append((ref, relation_type, permission))
                    self.relation_calls += 1
                    if self.detach_during_lookup and self.relation_calls % 2 == 0:
                        return ()
                    if ref != domain_ref or relation_type != "domain-watcher.domain.hosted_on":
                        return ()
                    return (self.hosting,)

            class DnsPort:
                def __init__(self): self.calls = []
                def query(self, ref, record_type, *, permission, context=None):
                    self.calls.append((ref, record_type, permission))
                    values = {"A": ("198.51.100.10",), "AAAA": (),
                              "CNAME": ("edge.example.test",)}[record_type]
                    return SimpleNamespace(
                        domain_ref=ref, query_name="lab.example.test",
                        record_type=record_type, canonical_name="lab.example.test",
                        records=tuple((record_type, value) for value in values),
                        ttl_seconds=60, answer_status="answer" if values else "no_data",
                        dnssec_state="indeterminate", proxy_state="indeterminate")
                def query_caa_policy(self, ref, *, permission, max_ancestors=5, context=None):
                    self.calls.append((ref, "CAA_POLICY", permission))
                    return SimpleNamespace(
                        domain_ref=ref, query_name="lab.example.test",
                        effective_name="example.test", checked_names=("lab.example.test", "example.test"),
                        records=(("CAA", '0 issue "letsencrypt.org"'),), ttl_seconds=60,
                        policy_status="found", complete=True,
                        dnssec_state="indeterminate", proxy_state="indeterminate")

            class Context:
                def __init__(self):
                    self.resources = Resources()
                    self.services = SimpleNamespace(plugin_ports={
                        "core.domain_dns_snapshot": DnsPort()})
                    self.settings = {"language": "en"}
                    self.policies = None
                def add_blueprint(self, blueprint, *, policies):
                    self.blueprint = blueprint
                    self.policies = policies
                def register_periodic_task(self, *_args): pass
                def add_menu_item(self, *_args): pass

            context = Context()
            SslManagerPlugin().register(context)
            app = Flask("ssl_dns_contract_test")
            app.register_blueprint(context.blueprint)
            response = app.test_client().get("/ssl-manager/dns?domain_ref=" + domain_ref)
            self.assertEqual(response.status_code, 200)
            self.assertIn(b"198.51.100.10", response.data)
            self.assertIn(b'0 issue &#34;letsencrypt.org&#34;', response.data)
            self.assertIn(b"indeterminate", response.data)
            self.assertEqual(context.policies["dns"], {"GET": "ssl-manager:diagnose"})
            self.assertEqual(context.resources.calls, [
                (domain_ref, "ssl-manager:diagnose"),
                (domain_ref, "domain-watcher.domain.hosted_on", "ssl-manager:diagnose"),
                (domain_ref, "ssl-manager:diagnose"),
                (domain_ref, "domain-watcher.domain.hosted_on", "ssl-manager:diagnose"),
            ])
            self.assertEqual(len(context.services.plugin_ports[
                "core.domain_dns_snapshot"].calls), 4)
            context.resources.detach_during_lookup = True
            changed = app.test_client().get("/ssl-manager/dns?domain_ref=" + domain_ref)
            self.assertEqual(changed.status_code, 200)
            self.assertIn(b"association changed during the lookup", changed.data)
            self.assertNotIn(b"198.51.100.10", changed.data)
            self.assertEqual(len(context.services.plugin_ports[
                "core.domain_dns_snapshot"].calls), 8)
            raw_name = app.test_client().get("/ssl-manager/dns?domain_ref=lab.example.test")
            self.assertEqual(raw_name.status_code, 404)
            self.assertEqual(len(context.services.plugin_ports[
                "core.domain_dns_snapshot"].calls), 8)
        finally:
            sys.path.remove(str(repository))

    def test_dashboard_revalidates_registry_bindings_and_isolates_accounts(self):
        import sys
        from pathlib import Path
        repository = Path(__file__).resolve().parents[4]
        sys.path.insert(0, str(repository))
        try:
            from core.app import create_core_app
            from core.contracts import AuthorizationDecision, CoreServices, Identity
            from core.plugin_registry import manifest_from_mapping
            from core.plugins import PluginSource
            from ssl_manager import create_plugin
            manifest = manifest_from_mapping(json.loads(
                (Path(__file__).resolve().parents[1] / "ssl_manager" / "manifest.json").read_text(encoding="utf-8")))

            class Host:
                def current_identity(self): return Identity("synthetic-user", "account-a", "client")
                def authorize(self, _request): return AuthorizationDecision(True)
                def emit(self, *_args, **_kwargs): return None

            server = type("Resource", (), {"id": "srv_a", "type": "server", "account_id": "account-a", "revision": 2})()
            hosting = type("Resource", (), {"id": "hosting_a", "type": "hosting", "account_id": "account-a", "revision": 3})()
            domain = type("Resource", (), {"id": "domain_a", "type": "domain", "account_id": "account-a", "revision": 4,
                                            "canonical_name": "a.example"})()
            cert = CertificateRecord(primary_name="a.example", manager=ManagerKind.CADDY,
                                     fingerprint_sha256="a" * 64, source="manager_inventory")
            storage_dir = tempfile.TemporaryDirectory()
            database_path = Path(storage_dir.name) / "ssl.sqlite3"
            connection = sqlite3.connect(database_path)
            repository_store = __import__("ssl_manager.repository", fromlist=["CertificateRepository"]).CertificateRepository
            repo = repository_store(connection)
            _, observation_id = repo.record_server_observation(cert, server_ref="srv_a", source="manager_inventory")
            repo.replace_server_inventory_bindings("srv_a", ((observation_id, "domain_a", "hosting_a", 4, 3, 2,
                                                                 datetime.now(timezone.utc).isoformat()),))
            class Storage:
                def connect(self): return sqlite3.connect(database_path)
                def migrate(self, migrations):
                    db = self.connect()
                    try:
                        for version in sorted(migrations): migrations[version](db)
                    finally:
                        db.close()
            storage = Storage()

            class RegistryView:
                def __init__(self): self.detached = False; self.transferred = False; self.permissions = []
                def get(self, resource_ref, *, permission):
                    self.permissions.append(permission)
                    if self.detached: return None
                    if resource_ref == "srv_a": return server
                    if resource_ref == "hosting_a": return hosting
                    if resource_ref == "domain_a":
                        return type("Resource", (), {"id": "domain_a", "type": "domain",
                            "account_id": "account-b" if self.transferred else "account-a",
                            "revision": 5 if self.transferred else 4,
                            "canonical_name": "a.example"})()
                    return None
                def related(self, resource_ref, relation_type, *, permission):
                    self.permissions.append(permission)
                    if self.detached: return ()
                    if self.transferred: return ()
                    return (hosting,)
            view = RegistryView()
            class Registry:
                def for_plugin(self, _plugin_id, _manifest, **_kwargs): return view
                def synchronize_lifecycle(self, _states): return None
            host = Host()
            app = create_core_app(
                secret_key="synthetic-ssl-manager-core-contract-key",
                services=CoreServices(identity=host, authorization=host, audit=host,
                                      resource_registry=Registry(),
                                      plugin_ports={"core.plugin_storage": storage}),
                sources=(PluginSource(manifest, create_plugin, port_keys=("core.plugin_storage",),
                                      resource_read_types=("server", "hosting", "domain"),
                                      resource_read_relations=("servers-manager.server.hosts_hosting",
                                                               "domain-watcher.domain.hosted_on")),),
                trusted_plugins={"ssl-manager"}, enabled_plugins={"ssl-manager"},
            )
            response = app.test_client().get("/ssl-manager?account_id=account-b")
            self.assertEqual(response.status_code, 200)
            self.assertIn(b"a.example", response.data)
            db = storage.connect()
            from ssl_manager.repository import CertificateRepository
            certificate_id = CertificateRepository(db).list_server_observations(("srv_a",))[0]["certificate_id"]
            db.close()
            detail = app.test_client().get("/ssl-manager/certificate?certificate_id=" + certificate_id)
            self.assertEqual(detail.status_code, 200)
            self.assertIn(b"SHA-256", detail.data)
            self.assertIn(b"origem", detail.data)
            self.assertIn(b"/ssl-manager/dns?domain_ref=domain_a", detail.data)
            self.assertEqual(app.test_client().get("/ssl-manager/certificate?certificate_id=" + "0" * 32).status_code, 404)
            view.transferred = True
            self.assertNotIn(b"a.example", app.test_client().get("/ssl-manager?account_id=account-a").data)
            self.assertEqual(app.test_client().get("/ssl-manager/certificate?certificate_id=" + certificate_id).status_code, 404)
            view.transferred = False
            view.detached = True
            self.assertEqual(app.test_client().get("/ssl-manager/certificate?certificate_id=" + certificate_id).status_code, 404)
            self.assertTrue(view.permissions)
            self.assertEqual(set(view.permissions), {"ssl-manager:view"})
            connection.close()
            storage_dir.cleanup()
        finally:
            sys.path.remove(str(repository))

    def test_storage_migration_is_plugin_private_and_idempotent(self):
        import sqlite3
        from ssl_manager.plugin import SslManagerPlugin
        db = sqlite3.connect(":memory:")
        try:
            SslManagerPlugin._migration_1(db)
            SslManagerPlugin._migration_1(db)
            SslManagerPlugin._migration_2(db)
            SslManagerPlugin._migration_2(db)
            SslManagerPlugin._migration_3(db)
            SslManagerPlugin._migration_3(db)
            SslManagerPlugin._migration_3(db)
            SslManagerPlugin._migration_3(db)
            tables = {row[0] for row in db.execute("SELECT name FROM sqlite_master WHERE type='table'")}
            self.assertEqual(tables, {"ssl_certificates", "ssl_alerts",
                                      "ssl_certificate_observations",
                                      "ssl_certificate_domain_bindings"})
        finally:
            db.close()

    def test_periodic_inventory_task_matches_manifest_and_fails_closed(self):
        from types import SimpleNamespace
        from ssl_manager.plugin import SslManagerPlugin
        manifest = json.loads((Path(__file__).resolve().parents[1] / "ssl_manager" / "manifest.json")
                              .read_text(encoding="utf-8"))
        self.assertEqual([task["id"] for task in manifest["periodic_tasks"]],
                         ["monitor_inventory"])
        self.assertEqual(len(manifest["events"]), 4)
        self.assertEqual(len(manifest["notification_events"]), 4)

        registered = {}
        class Context:
            def register_periodic_task(self, task_id, handler):
                registered[task_id] = handler
            def add_blueprint(self, *_args, **_kwargs): pass
            def add_menu_item(self, *_args, **_kwargs): pass

        plugin = SslManagerPlugin()
        plugin.register(Context())
        self.assertEqual(set(registered), {"monitor_inventory"})
        self.assertIs(registered["monitor_inventory"].__self__, plugin)
        self.assertIs(registered["monitor_inventory"].__func__, SslManagerPlugin.monitor_inventory)

        no_storage = SimpleNamespace(services=SimpleNamespace(plugin_ports={}))
        plugin.initialize(no_storage)
        self.assertEqual(plugin.monitor_inventory(), {"status": "integration_unavailable", "checked": 0})

    def test_inventory_task_uses_only_three_host_contracts_and_reconciles_locally(self):
        from types import SimpleNamespace
        from ssl_manager.plugin import SslManagerPlugin
        class Storage:
            def __init__(self):
                self.migrations = None
                self.directory = tempfile.TemporaryDirectory()
                self.path = Path(self.directory.name) / "plugin.sqlite3"
            def connect(self):
                return sqlite3.connect(self.path, isolation_level=None)
            def migrate(self, migrations):
                self.migrations = migrations
                db = self.connect()
                try:
                    db.execute("BEGIN EXCLUSIVE")
                    for version in sorted(migrations):
                        migrations[version](db)
                    db.commit()
                finally:
                    db.close()
                return max(migrations)

        server = SimpleNamespace(id="srv_a", type="server", account_id="account_a", revision=2)
        hosting = SimpleNamespace(id="hosting_a", type="hosting", account_id="account_a", revision=3)
        domain = SimpleNamespace(id="domain_a", type="domain", account_id="account_a", revision=4,
                                 canonical_name="lab.example.test")
        class Reader:
            def __init__(self): self.calls = []
            def discover(self, resource_type):
                self.calls.append(("discover", resource_type))
                return {"server": (server,), "domain": (domain,)}[resource_type]
            def related(self, resource_ref, relation_type):
                self.calls.append(("related", resource_ref, relation_type))
                return (hosting,)
        observed = datetime.now(timezone.utc)
        expiry = observed + timedelta(days=10)
        inventory_page = {
            "schema_version": 1,
            "server_ref": "srv_a",
            "observed_at": observed.isoformat(),
            "next_cursor": None,
            "partial": False, "status": "complete", "errors": [],
            "items": [{
                "manager_id": "caddy", "manager_instance_ref": "manager_a",
                "certificate_ref": "certificate_a", "lineage_ref": None,
                "configured_names": ["lab.example.test"],
                "certificate_sans": ["lab.example.test"],
                "configuration_state": "active", "artifact_state": "present",
                "renewal": {"mode": "native_automatic", "state": "scheduled",
                            "next_attempt_at": None},
                "issuer": "Example ACME", "not_before": (observed - timedelta(days=30)).isoformat(),
                "not_after": expiry.isoformat(), "fingerprint_sha256": "a" * 64,
                "chain_status": "valid", "configured_binding_state": "matches_certificate",
                "source_observed_at": observed.isoformat(),
            }],
        }
        class InventorySource:
            def __init__(self): self.calls = []
            def inventory(self, **kwargs):
                self.calls.append(kwargs)
                return inventory_page

        requested_ports = []
        class Ports(dict):
            def get(self, key, default=None):
                requested_ports.append(key)
                if key not in {"core.plugin_storage", "core.worker_resource_reader",
                               "servers_manager.certificate_inventory.v1"}:
                    raise AssertionError(f"unapproved port requested: {key}")
                return super().get(key, default)

        storage, reader, source = Storage(), Reader(), InventorySource()
        context = SimpleNamespace(services=SimpleNamespace(plugin_ports=Ports({
            "core.plugin_storage": storage,
            "core.worker_resource_reader": reader,
            "servers_manager.certificate_inventory.v1": source,
        })))
        plugin = SslManagerPlugin()
        plugin.initialize(context)
        self.assertEqual(set(storage.migrations), {1, 2, 3})
        self.assertEqual(plugin.monitor_inventory(), {
            "status": "ok", "checked": 1, "items": 1,
            "servers": 1, "expiry_findings": 1})
        self.assertEqual(source.calls, [{"server_ref": "srv_a",
                                        "authorized_domain_refs": ("domain_a",),
                                        "cursor": None, "limit": 100}])
        self.assertEqual(set(requested_ports), {
            "core.plugin_storage", "core.worker_resource_reader",
            "servers_manager.certificate_inventory.v1"})
        from ssl_manager.repository import CertificateRepository
        db = storage.connect()
        try:
            repository = CertificateRepository(db)
            persisted = repository.list_all()
            self.assertEqual(len(persisted), 1)
            self.assertIsNone(persisted[0].account_id)
            rows = repository.list_server_observations(("srv_a",))
            self.assertEqual(len(rows), 1)
            self.assertEqual(rows[0]["source"], "manager_inventory")
            bound = repository.list_authorized_domain_observations((("domain_a", "hosting_a", "srv_a"),))
            self.assertEqual(len(bound), 1)
            self.assertEqual((bound[0]["domain_revision"], bound[0]["hosting_revision"],
                              bound[0]["server_revision"]), (4, 3, 2))
        finally:
            db.close()
            storage.directory.cleanup()


class CoreResourceShapeTests(unittest.TestCase):
    def test_domain_name_comes_from_real_registry_metadata_fqdn(self):
        import sys
        repository = Path(__file__).resolve().parents[4]
        sys.path.insert(0, str(repository))
        try:
            from core.resource_registry import Resource
            from ssl_manager.plugin import SslManagerPlugin
            resource = Resource(
                id="res_" + "a" * 32, type="domain", account_id="account-a",
                provider_id="domain-watcher", service_id="domain.hosting",
                status="active", metadata={"fqdn": "Lab.Example.Test."},
                revision=7, last_validated_at="2026-12-01T00:00:00+00:00")
            self.assertEqual(SslManagerPlugin._canonical_domain_names(resource),
                             frozenset({"lab.example.test"}))

            # A present Registry metadata object is authoritative; never use
            # a conflicting ad-hoc attribute as a fallback.
            conflicting = type("Domain", (), {
                "metadata": {"fqdn": "lab.example.test"},
                "canonical_name": "other.example.test"})()
            self.assertEqual(SslManagerPlugin._canonical_domain_names(conflicting),
                             frozenset({"lab.example.test"}))
            malformed = type("Domain", (), {
                "metadata": {}, "canonical_name": "other.example.test"})()
            with self.assertRaisesRegex(ValueError, "worker_domain_names_invalid"):
                SslManagerPlugin._canonical_domain_names(malformed)
        finally:
            sys.path.remove(str(repository))

    def test_assistant_action_contracts_and_read_only_inventory_handler(self):
        import sys
        from types import SimpleNamespace
        from pathlib import Path
        repository = Path(__file__).resolve().parents[4]
        sys.path.insert(0, str(repository))
        try:
            from core.plugin_registry import manifest_from_mapping
            from ssl_manager.plugin import SslManagerPlugin, _InventoryViewRecord
            manifest_path = Path(__file__).resolve().parents[1] / "ssl_manager" / "manifest.json"
            manifest = manifest_from_mapping(json.loads(manifest_path.read_text(encoding="utf-8")))
            actions = {item["id"]: item for item in manifest.assistant_actions}
            self.assertEqual(set(actions), {"inventory.by_domain", "certificate.validity",
                                            "domain.preflight"})
            for action in actions.values():
                self.assertEqual(action["effect"], "read")
                self.assertFalse(action["confirmation_required"])

            domain_ref = "res_" + "b" * 32
            domain = SimpleNamespace(id=domain_ref, type="domain", account_id="acct-a",
                                     revision=1, metadata={"fqdn": "owned.example"})
            hosting = SimpleNamespace(id="res_" + "c" * 32, type="hosting",
                                      account_id="acct-a", revision=2)
            domain_b_ref = "res_" + "d" * 32
            domain_b = SimpleNamespace(id=domain_b_ref, type="domain", account_id="acct-b",
                                       revision=1, metadata={"fqdn": "private.example"})
            hosting_b = SimpleNamespace(id="res_" + "e" * 32, type="hosting",
                                        account_id="acct-b", revision=2)
            class Resources:
                def get(self, ref, *, permission):
                    return ({domain_ref: domain, domain_b_ref: domain_b}.get(ref)
                            if permission in {"ssl-manager:view", "ssl-manager:diagnose"}
                            else None)
                def related(self, ref, relation, *, permission):
                    if (ref == domain_ref and relation == "domain-watcher.domain.hosted_on"
                            and permission in {"ssl-manager:view", "ssl-manager:diagnose"}):
                        return (hosting,)
                    if (ref == domain_b_ref and relation == "domain-watcher.domain.hosted_on"
                            and permission in {"ssl-manager:view", "ssl-manager:diagnose"}):
                        return (hosting_b,)
                    return ()
            plugin = SslManagerPlugin()
            principal = SimpleNamespace(client=SimpleNamespace(access_account_id="acct-a"))
            def action_context(local_id, permission, client=principal.client, ref=domain_ref,
                               require_current=lambda: True):
                return SimpleNamespace(
                    plugin_id="ssl-manager", action_id=f"ssl-manager.{local_id}",
                    action_version="1.0.0", scope="resource",
                    service_key="ssl.hosting", capability=permission, client=client,
                    resource_type="domain", resource_id=ref,
                    resource_refs=(("domain", ref),),
                    require_current=require_current)
            source = SimpleNamespace(inventory=lambda **_kwargs: None)
            plugin.context = SimpleNamespace(
                resources=Resources(), services=SimpleNamespace(
                    assistant_action_context=action_context(
                        "inventory.by_domain", "ssl-manager:view"),
                    plugin_ports={"servers_manager.certificate_inventory.v1": source}))
            record = CertificateRecord(
                primary_name="owned.example", sans=("owned.example", "other-tenant.example"),
                manager=ManagerKind.CADDY, issuer="Test CA", expires_at=datetime.now(timezone.utc),
                fingerprint_sha256="a" * 64, auto_renewal=True,
                source="manager_inventory", metadata={"path": "/must/not/leak"})
            plugin._authorized_inventory_entries = lambda: (
                _InventoryViewRecord("c" * 32, record, (domain_ref,)),)
            result = plugin.assistant_inventory(parameters={"limit": 10}, principal=principal,
                                                resource_id=domain_ref, idempotency_key="x" * 16,
                                                assistant_action_context=action_context(
                                                    "inventory.by_domain", "ssl-manager:view"),
                                                client=principal.client)
            self.assertEqual(result["status"], "available")
            self.assertEqual(len(result["certificates"]), 1)
            output = json.dumps(result)
            self.assertNotIn("other-tenant.example", output)
            self.assertNotIn("must/not/leak", output)
            self.assertNotIn("acct-a", output)
            live = [True]
            plugin._authorized_inventory_entries = lambda: (
                live.__setitem__(0, False)
                or (_InventoryViewRecord("c" * 32, record, (domain_ref,)),))
            with self.assertRaises(PermissionError):
                plugin.assistant_inventory(
                    parameters={"limit": 10}, principal=principal,
                    resource_id=domain_ref, idempotency_key="r" * 16,
                    assistant_action_context=action_context(
                        "inventory.by_domain", "ssl-manager:view",
                        require_current=lambda: live[0]), client=principal.client)
            denied = SimpleNamespace(client=SimpleNamespace(access_account_id="acct-b"))
            with self.assertRaises(PermissionError):
                plugin.assistant_inventory(parameters={"limit": 10}, principal=denied,
                                           resource_id=domain_ref, idempotency_key="x" * 16,
                                           assistant_action_context=action_context(
                                               "inventory.by_domain", "ssl-manager:view"),
                                           client=denied.client)
            with self.assertRaises(PermissionError):
                plugin.assistant_inventory(parameters={"limit": 10}, principal=principal,
                                           resource_id=domain_b_ref, idempotency_key="b" * 16,
                                           assistant_action_context=action_context(
                                               "inventory.by_domain", "ssl-manager:view"),
                                           client=principal.client)
            plugin.context.services.plugin_ports = {}
            no_source = plugin.assistant_inventory(
                parameters={"limit": 10}, principal=principal, client=principal.client,
                resource_id=domain_ref, idempotency_key="z" * 16,
                assistant_action_context=action_context(
                    "inventory.by_domain", "ssl-manager:view"))
            self.assertEqual(no_source, {"status": "unavailable", "certificates": [],
                                         "truncated": False})
            validity = plugin.assistant_validity(
                parameters={"limit": 10}, principal=principal, client=principal.client,
                resource_id=domain_ref, idempotency_key="v" * 16,
                assistant_action_context=action_context(
                    "certificate.validity", "ssl-manager:view"))
            self.assertEqual(validity, {"status": "unavailable", "certificates": [],
                                        "truncated": False})
            plugin.context.services = SimpleNamespace(plugin_ports={})
            preflight = plugin.assistant_preflight(
                parameters={"include_records": False}, principal=principal,
                resource_id=domain_ref, idempotency_key="y" * 16,
                assistant_action_context=action_context(
                    "domain.preflight", "ssl-manager:diagnose"))
            self.assertEqual(preflight["status"], "unavailable")
            self.assertFalse(preflight["issuance_ready"])

            class DnsSnapshot:
                def query(self, ref, record_type, *, permission):
                    values = {"A": ("198.51.100.8",), "AAAA": (), "CNAME": ()}[record_type]
                    return SimpleNamespace(
                        domain_ref=ref, record_type=record_type,
                        query_name="owned.example", canonical_name="owned.example",
                        answer_status="answer" if values else "no_data",
                        records=tuple((record_type, value) for value in values),
                        dnssec_state="indeterminate", proxy_state="indeterminate",
                        ttl_seconds=60)
                def query_caa_policy(self, ref, *, permission, max_ancestors=5):
                    return SimpleNamespace(
                        domain_ref=ref, query_name="owned.example", effective_name=None,
                        checked_names=("owned.example",), records=(),
                        policy_status="not_found", complete=True,
                        dnssec_state="indeterminate", proxy_state="indeterminate",
                        ttl_seconds=60)
            plugin.context.services = SimpleNamespace(
                assistant_action_context=action_context(
                    "domain.preflight", "ssl-manager:diagnose"),
                plugin_ports={"core.domain_dns_snapshot": DnsSnapshot()})
            preflight = plugin.assistant_preflight(
                parameters={"include_records": True}, principal=principal,
                resource_id=domain_ref, idempotency_key="w" * 16,
                assistant_action_context=action_context(
                    "domain.preflight", "ssl-manager:diagnose"))
            self.assertEqual(preflight["status"], "available")
            self.assertEqual(preflight["answers"][0]["records"], ["198.51.100.8"])
            self.assertEqual(preflight["proxy_state"], "indeterminate")
            self.assertFalse(preflight["issuance_ready"])
        finally:
            sys.path.remove(str(repository))

    def test_only_declared_read_handlers_are_registered(self):
        from ssl_manager.plugin import SslManagerPlugin
        registered = {}
        class Context:
            def register_assistant_action(self, action_id, handler):
                registered[action_id] = handler
                return True
            def register_periodic_task(self, *_args): pass
            def add_blueprint(self, *_args, **_kwargs): pass
            def add_menu_item(self, *_args, **_kwargs): pass
        plugin = SslManagerPlugin()
        plugin.register(Context())
        self.assertEqual(set(registered), {"inventory.by_domain", "certificate.validity",
                                           "domain.preflight"})
        self.assertIs(registered["inventory.by_domain"].__self__, plugin)
        self.assertIs(registered["certificate.validity"].__self__, plugin)
        self.assertIs(registered["domain.preflight"].__self__, plugin)


class PublicProbeTests(unittest.TestCase):
    def test_validation_failure_is_inconclusive_and_sanitized(self):
        original_resolve = socket.getaddrinfo
        original_create = socket.create_connection
        original_socket = socket.socket
        original_context_factory = ssl.create_default_context
        socket.getaddrinfo = lambda *_args, **_kwargs: [(socket.AF_INET, socket.SOCK_STREAM, 6, "", ("8.8.8.8", 443))]

        class FakeSocket:
            def settimeout(self, *_args): pass
            def connect(self, *_args): pass
            def __enter__(self): return self
            def __exit__(self, *_args): pass

        class FakeContext:
            def wrap_socket(self, *_args, **_kwargs):
                raise ssl.SSLCertVerificationError("sensitive transport detail")

        socket.socket = lambda *_args, **_kwargs: FakeSocket()
        ssl.create_default_context = lambda: FakeContext()
        try:
            result = probe_public_tls("invalid.example", timeout_seconds=1)
        finally:
            socket.getaddrinfo = original_resolve
            socket.create_connection = original_create
            socket.socket = original_socket
            ssl.create_default_context = original_context_factory
        self.assertIsNone(result.certificate)
        self.assertEqual(result.source, "public")
        self.assertEqual(result.diagnostics[0].code, "TLS_PUBLIC_PROBE_FAILED")
        self.assertFalse(result.diagnostics[0].conclusive)
        self.assertNotIn("sensitive", str(result.diagnostics[0].evidence))

    def test_probe_rejects_private_resolution_before_connecting(self):
        original = socket.getaddrinfo
        socket.getaddrinfo = lambda *_args, **_kwargs: [(socket.AF_INET, socket.SOCK_STREAM, 6, "", ("127.0.0.1", 443))]
        try:
            result = probe_public_tls("loopback.example", timeout_seconds=1)
        finally:
            socket.getaddrinfo = original
        self.assertEqual(result.diagnostics[0].code, "TLS_PROBE_TARGET_NOT_PUBLIC")


class NativeShellIntegrationTests(unittest.TestCase):
    def test_dashboard_content_uses_native_shell_and_autoescapes_inventory_values(self):
        from flask import Flask
        from jinja2 import DictLoader
        from ssl_manager.plugin import _render_native_shell
        app = Flask(__name__)
        app.jinja_loader = DictLoader({
            "client_base.html": "<html data-theme='dark'><head><title>{% block title %}{% endblock %}</title></head>"
                                 "<body><nav id='mission-control-nav'>Menu</nav><main class='shell'>{% block content %}{% endblock %}</main></body></html>"
        })
        with app.app_context():
            rendered = _render_native_shell(
                "<!doctype html><style>.card{border:1px solid red}</style><main>{% autoescape true %}<h1>{{ label }}</h1>{% endautoescape %}</main>",
                title="SSL", label="<img src=x>")
        self.assertIn("mission-control-nav", rendered)
        self.assertIn("data-theme='dark'", rendered)
        self.assertIn("&lt;img src=x&gt;", rendered)
        self.assertIn(".card{border:1px solid red}", rendered)

    def test_probe_bounds_timeout(self):
        with self.assertRaises(ValueError):
            probe_public_tls("example.com", timeout_seconds=20)


class WorkflowTests(unittest.TestCase):
    def setUp(self):
        self.db = sqlite3.connect(":memory:", isolation_level=None)
        self.queue = OperationQueue(self.db, base_backoff_seconds=2, max_backoff_seconds=8)
        self.now = datetime(2026, 11, 29, tzinfo=timezone.utc)

    def tearDown(self):
        self.db.close()

    def test_domain_set_lock_and_idempotency(self):
        first = self.queue.enqueue(kind=OperationKind.ISSUE, names=("www.example.com", "example.com"), idempotency_key="event:1", now=self.now)
        duplicate_key = self.queue.enqueue(kind=OperationKind.ISSUE, names=("EXAMPLE.COM.", "www.example.com"), idempotency_key="event:1", now=self.now)
        duplicate_lock = self.queue.enqueue(kind=OperationKind.RENEW, names=("example.com", "www.example.com"), idempotency_key="event:2", now=self.now)
        self.assertEqual(first.operation_id, duplicate_key.operation_id)
        self.assertEqual(first.operation_id, duplicate_lock.operation_id)
        self.assertEqual(first.lock_key, certificate_set_key(("example.com", "www.example.com")))
        with self.assertRaisesRegex(ValueError, "domain name"):
            self.queue.enqueue(kind=OperationKind.ISSUE, names=("localhost",), idempotency_key="bad-domain", now=self.now)

    def test_claim_retry_backoff_and_stale_recovery(self):
        operation = self.queue.enqueue(kind=OperationKind.DIAGNOSE, names=("example.com",), idempotency_key="diag:1", now=self.now)
        claimed = self.queue.claim(now=self.now)
        self.assertEqual(claimed.status, OperationStatus.RUNNING)
        retried = self.queue.finish(claimed.operation_id, success=False, error_code="SERVER_TIMEOUT", retryable=True, now=self.now)
        self.assertEqual(retried.status, OperationStatus.RETRY)
        self.assertEqual(retried.next_attempt_at, self.now + timedelta(seconds=2))
        second = self.queue.claim(now=self.now + timedelta(seconds=2))
        self.assertEqual(second.attempts, 2)
        count = self.queue.recover_stale(older_than=self.now + timedelta(seconds=3), now=self.now + timedelta(seconds=10))
        self.assertEqual(count, 1)
        recovered = self.queue.claim(now=self.now + timedelta(seconds=10))
        self.assertEqual(recovered.operation_id, operation.operation_id)

    def test_error_text_is_never_persisted_as_diagnostic(self):
        operation = self.queue.enqueue(kind=OperationKind.DIAGNOSE, names=("example.com",), idempotency_key="diag:secret", now=self.now)
        claimed = self.queue.claim(now=self.now)
        with self.assertRaisesRegex(ValueError, "stable uppercase code"):
            self.queue.finish(claimed.operation_id, success=False, error_code="password=do-not-store", now=self.now)

    def test_invalid_certificate_transition_is_rejected(self):
        with self.assertRaisesRegex(ValueError, "invalid certificate state transition"):
            transition_certificate_state(OperationalState.ACTIVE, OperationalState.ISSUING)

    def test_reconciliation_keeps_valid_cdn_separate_from_invalid_origin(self):
        state = reconcile_observations(public_state=OperationalState.ACTIVE,
                                       origin_state=OperationalState.EXPIRED,
                                       manager="caddy", has_active_hosting=True,
                                       has_authorized_server=True)
        self.assertEqual(state, OperationalState.EXPIRED)

    def test_reconciliation_without_hosting_waits(self):
        state = reconcile_observations(public_state=OperationalState.ACTIVE,
                                       origin_state=OperationalState.ACTIVE,
                                       manager="caddy", has_active_hosting=False,
                                       has_authorized_server=False)
        self.assertEqual(state, OperationalState.AWAITING_HOSTING)

    def test_reconciliation_without_authorized_server_never_claims_active(self):
        state = reconcile_observations(public_state=OperationalState.ACTIVE,
                                       origin_state=OperationalState.ACTIVE,
                                       manager="caddy", has_active_hosting=True,
                                       has_authorized_server=False)
        self.assertNotEqual(state, OperationalState.ACTIVE)

    def test_inventory_filter_and_sort_are_bounded(self):
        records = (
            CertificateRecord(primary_name="z.example", manager=ManagerKind.CADDY),
            CertificateRecord(primary_name="a.example", manager=ManagerKind.CERTBOT),
        )
        filtered = filter_inventory(records, query="A.EXAMPLE", sort_by="primary_name")
        self.assertEqual([record.primary_name for record in filtered], ["a.example"])
        with self.assertRaisesRegex(ValueError, "sort field"):
            filter_inventory(records, sort_by="account_id")
        with self.assertRaisesRegex(ValueError, "pagination"):
            filter_inventory(records, limit=10000)

    def test_management_conflict_blocks_operations(self):
        diagnostic = diagnose_management_conflict({"caddy", "certbot"}, public_name="example.com")
        self.assertEqual(diagnostic.code, "TLS_MANAGER_CONFLICT")
        ready, diagnostics = issuance_readiness(DnsSnapshot(queried=True, a_records=("203.0.113.5",)),
                                                manager="caddy", validation_method="http-01",
                                                managers_observed={"caddy", "certbot"})
        self.assertFalse(ready)
        self.assertIn("TLS_MANAGER_CONFLICT", {item.code for item in diagnostics})

    def test_dns01_without_authorized_provider_is_blocked(self):
        ready, diagnostics = issuance_readiness(DnsSnapshot(queried=True, a_records=("203.0.113.5",)),
                                                manager="caddy", validation_method="dns-01")
        self.assertFalse(ready)
        self.assertIn("ACME_DNS_ADAPTER_UNAVAILABLE", {item.code for item in diagnostics})

    def test_acme_failure_categories_are_stable_and_unknown_is_inconclusive(self):
        rate = diagnose_acme_failure("rate-limit", evidence_code="RATE_LIMITED",
                                     safe_evidence={"retry_after_seconds": 3600, "raw_output": "secret"})
        unknown = diagnose_acme_failure("unclassified")
        self.assertEqual(rate.code, "ACME_RATE_LIMITED")
        self.assertNotIn("raw_output", rate.evidence)
        self.assertFalse(rate.retry_automatically)
        self.assertFalse(unknown.conclusive)

    def test_full_synthetic_lab_domain_dns_alert_staging_origin_resolution_flow(self):
        """Eight-step acceptance path with fake DNS, ACME staging and origin ports only."""
        repository = CertificateRepository(self.db)
        domain = "ssl-lab.example.test"
        expected = ("198.51.100.25",)
        self.assertEqual(domain, "ssl-lab.example.test")  # synthetic domain attached to lab hosting

        bad_dns = DnsSnapshot(queried=True, a_records=("203.0.113.25",),
                              expected_addresses=expected, propagated=True)
        bad_diagnostics = diagnose_dns(bad_dns)
        self.assertIn("DNS_ADDRESS_MISMATCH", {item.code for item in bad_diagnostics})
        alert_key = f"domain:{domain}:DNS_ADDRESS_MISMATCH"
        repository.open_alert(dedupe_key=alert_key, domain_name=domain,
                              code="DNS_ADDRESS_MISMATCH", severity="error",
                              summary="Synthetic DNS target mismatch")

        fixed_dns = DnsSnapshot(queried=True, a_records=expected,
                                expected_addresses=expected, propagated=True,
                                caa_authorized=True, dnssec_valid=True)
        self.assertEqual(diagnose_dns(fixed_dns), ())
        retry = self.queue.enqueue(kind=OperationKind.DIAGNOSE, names=(domain,),
                                   idempotency_key="lab:dns-corrected:1", now=self.now)
        retry = self.queue.claim(now=self.now)
        self.assertEqual(retry.kind, OperationKind.DIAGNOSE)
        self.queue.finish(retry.operation_id, success=True, now=self.now)

        class AcmeStaging:
            def __init__(self): self.calls = []
            def issue(self, names, *, directory):
                self.calls.append((tuple(names), directory))
                return CertificateRecord(
                    primary_name=domain, sans=(domain,), manager=ManagerKind.CADDY,
                    issuer="Synthetic ACME Staging CA",
                    expires_at=self.now + timedelta(days=90),
                    fingerprint_sha256="ab" * 32, chain_trusted=False,
                    auto_renewal=True, source="synthetic-origin",
                )
        staging = AcmeStaging()
        staging.now = self.now
        issue = self.queue.enqueue(kind=OperationKind.ISSUE, names=(domain,),
                                   idempotency_key="lab:issue-staging:1", now=self.now)
        issue = self.queue.claim(now=self.now)
        issued = staging.issue(issue.names, directory="https://acme-staging-v02.api.letsencrypt.org/directory")
        self.assertEqual(staging.calls[0][1], "https://acme-staging-v02.api.letsencrypt.org/directory")
        self.queue.finish(issue.operation_id, success=True, now=self.now)

        class Origin:
            def observe_installed_certificate(self, hostname):
                self.asserted_hostname = hostname
                return issued
        origin = Origin()
        served = origin.observe_installed_certificate(domain)
        self.assertEqual(origin.asserted_hostname, domain)
        self.assertEqual(served.fingerprint_sha256, issued.fingerprint_sha256)
        self.assertEqual(served.source, "synthetic-origin")

        public_edge = CertificateRecord(
            primary_name=domain, sans=(domain,), manager=ManagerKind.UNKNOWN,
            fingerprint_sha256=issued.fingerprint_sha256, source="synthetic-public-edge",
        )
        self.assertEqual(compare_public_and_expected(
            public_edge, expected_fingerprint=served.fingerprint_sha256,
            expected_names=(domain,)), ())
        self.assertTrue(repository.resolve_alert(alert_key, now=self.now))
        self.assertEqual(repository.list_open_alerts(), ())


class RepositoryTests(unittest.TestCase):
    def setUp(self):
        self.db = sqlite3.connect(":memory:")
        self.repository = CertificateRepository(self.db)

    def tearDown(self):
        self.db.close()

    def test_orphan_certificate_is_stored_without_account_claim(self):
        record = CertificateRecord(primary_name="old.example", manager=ManagerKind.CADDY,
                                   fingerprint_sha256="a" * 64, account_id="untrusted-account")
        cert_id = self.repository.upsert_observation(record)
        stored = self.repository.get(cert_id)
        self.assertIsNone(stored.account_id)
        self.assertFalse(stored.ownership_confirmed)
        self.assertEqual(len(self.repository.list_all()), 1)

    def test_account_queries_do_not_leak_other_tenants_or_orphans(self):
        a = CertificateRecord(primary_name="a.example", fingerprint_sha256="a" * 64)
        b = CertificateRecord(primary_name="b.example", fingerprint_sha256="b" * 64)
        self.repository.upsert_observation(a)
        self.repository.upsert_observation(b)
        self.assertEqual({item.primary_name for item in self.repository.list_all()}, {"a.example", "b.example"})
        columns = {row["name"] for row in self.repository.db.execute("PRAGMA table_info(ssl_certificates)")}
        self.assertFalse({"account_ref", "service_ref", "server_ref"}.intersection(columns))

    def test_san_certificate_is_persisted_as_one_certificate_with_all_names(self):
        cert = CertificateRecord(
            primary_name="lab.example.test", sans=("www.lab.example.test", "api.lab.example.test"),
            fingerprint_sha256="c" * 64, manager=ManagerKind.CADDY,
        )
        certificate_id, _ = self.repository.record_server_observation(
            cert, server_ref="srv_lab_01", source="manager_inventory",
        )
        stored = self.repository.get(certificate_id)
        self.assertEqual(stored.sans, ("www.lab.example.test", "api.lab.example.test"))
        self.assertEqual(len(self.repository.list_all()), 1)
        self.assertFalse(stored.ownership_confirmed)
        self.assertIsNone(stored.account_id)

    def test_two_certificates_for_same_domain_remain_distinct(self):
        first = CertificateRecord(primary_name="lab.example.test", manager=ManagerKind.CADDY,
                                  fingerprint_sha256="1" * 64)
        second = CertificateRecord(primary_name="lab.example.test", manager=ManagerKind.CERTBOT,
                                   fingerprint_sha256="2" * 64)
        first_id = self.repository.upsert_observation(first)
        second_id = self.repository.upsert_observation(second)
        self.assertNotEqual(first_id, second_id)
        self.assertEqual({record.fingerprint_sha256 for record in self.repository.list_all()},
                         {"1" * 64, "2" * 64})

    def test_fingerprint_change_after_renewal_keeps_history(self):
        before = CertificateRecord(primary_name="lab.example.test", manager=ManagerKind.CADDY,
                                   fingerprint_sha256="3" * 64, source="origin_tls")
        after = CertificateRecord(primary_name="lab.example.test", manager=ManagerKind.CADDY,
                                  fingerprint_sha256="4" * 64, source="origin_tls")
        before_id, _ = self.repository.record_server_observation(
            before, server_ref="srv_lab_01", source="origin_tls", sni="lab.example.test",
        )
        after_id, _ = self.repository.record_server_observation(
            after, server_ref="srv_lab_01", source="origin_tls", sni="lab.example.test",
        )
        self.assertNotEqual(before_id, after_id)
        self.assertEqual({r.fingerprint_sha256 for r in self.repository.list_all()}, {"3" * 64, "4" * 64})
        current = self.repository.list_server_observations(("srv_lab_01",))
        history = self.repository.list_server_observations(("srv_lab_01",), include_history=True)
        self.assertEqual(len(current), 1)
        self.assertEqual(current[0]["certificate_id"], after_id)
        history_by_id = {row["certificate_id"]: row["observation_state"] for row in history}
        self.assertEqual(history_by_id, {before_id: "superseded", after_id: "current"})

    def test_domain_transfer_scopes_observations_to_current_core_server_refs(self):
        cert = CertificateRecord(primary_name="lab.example.test", manager=ManagerKind.CADDY,
                                 fingerprint_sha256="5" * 64)
        self.repository.record_server_observation(cert, server_ref="srv_before_transfer",
                                                  source="origin_tls")
        self.repository.record_server_observation(cert, server_ref="srv_after_transfer",
                                                  source="origin_tls")
        # The caller supplies the currently authorized Server refs from Core;
        # a hostname match or old observation never grants the previous server.
        current = self.repository.list_server_observations(("srv_after_transfer",))
        self.assertEqual([row["server_ref"] for row in current], ["srv_after_transfer"])
        self.assertEqual(self.repository.list_server_observations(()), ())

    def test_domain_binding_requires_exact_registry_refs_after_transfer_or_detach(self):
        cert = CertificateRecord(primary_name="lab.example.test", manager=ManagerKind.CADDY,
                                 fingerprint_sha256="7" * 64, source="manager_inventory")
        _, observation_id = self.repository.record_server_observation(
            cert, server_ref="srv_a", source="manager_inventory")
        self.repository.replace_server_inventory_bindings(
            "srv_a", ((observation_id, "domain_a", "hosting_a", 4, 3, 2,
                       datetime.now(timezone.utc).isoformat()),))
        self.assertEqual(len(self.repository.list_authorized_domain_observations(
            (("domain_a", "hosting_a", "srv_a"),))), 1)
        # A transfer changes the Domain ref; a detach changes the relation tuple.
        self.assertEqual(self.repository.list_authorized_domain_observations(
            (("domain_b", "hosting_b", "srv_b"),)), ())
        self.assertEqual(self.repository.list_authorized_domain_observations(
            (("domain_a", "hosting_b", "srv_a"),)), ())
        self.repository.replace_server_inventory_bindings("srv_a", ())
        self.assertEqual(self.repository.list_authorized_domain_observations(
            (("domain_a", "hosting_a", "srv_a"),)), ())

    def test_same_manager_certificate_on_multiple_servers_keeps_both_inventories(self):
        cert = CertificateRecord(primary_name="shared.example.test", manager=ManagerKind.CADDY,
                                 sans=("www.shared.example.test",), fingerprint_sha256="6" * 64,
                                 source="manager_inventory")
        first_id, _ = self.repository.record_server_observation(
            cert, server_ref="srv_one", source="manager_inventory")
        second_id, _ = self.repository.record_server_observation(
            cert, server_ref="srv_two", source="manager_inventory")
        self.assertNotEqual(first_id, second_id)
        self.assertEqual({r.fingerprint_sha256 for r in self.repository.list_all()}, {"6" * 64})
        first_rows = self.repository.list_server_observations(("srv_one",))
        second_rows = self.repository.list_server_observations(("srv_two",))
        self.assertEqual([row["server_ref"] for row in first_rows], ["srv_one"])
        self.assertEqual([row["server_ref"] for row in second_rows], ["srv_two"])

    def test_alert_deduplication_escalation_and_resolution(self):
        first = self.repository.open_alert(dedupe_key="domain:example.com:DNS_NO_RECORDS",
            domain_name="example.com", code="DNS_NO_RECORDS", severity="warning", summary="No DNS records")
        second = self.repository.open_alert(dedupe_key="domain:example.com:DNS_NO_RECORDS",
            domain_name="example.com", code="DNS_NO_RECORDS", severity="error", summary="Still no DNS records")
        alerts = self.repository.list_open_alerts()
        self.assertEqual(first, second)
        self.assertEqual(len(alerts), 1)
        self.assertEqual(alerts[0]["occurrence_count"], 2)
        self.assertEqual(alerts[0]["severity"], "error")
        self.assertTrue(self.repository.resolve_alert("domain:example.com:DNS_NO_RECORDS"))
        self.assertEqual(self.repository.list_open_alerts(), ())


if __name__ == "__main__":
    unittest.main()
