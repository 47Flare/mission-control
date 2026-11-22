from __future__ import annotations

from datetime import datetime, timedelta, timezone
import hashlib
import json
import os
import _socket
import re
from pathlib import Path
import socket
import sqlite3
import tempfile
import threading
import types
import unittest
from unittest.mock import patch

import requests
from flask import Flask, request
from werkzeug.serving import make_server

from core.application_gateway import (
    APPLICATION_GATEWAY_AUTHORIZATION_VERSION,
    GatewayAuthorizationHost,
    GatewayAuthorizationRequest,
    GatewayContractError,
    GatewaySessionContext,
    GatewayTargetPolicy,
    create_gateway_authorization_app,
    create_gateway_proxy_app,
    create_mtls_server,
    load_standalone_gateway_host,
    register_gateway_launch_route,
)
from core.dashboard_shell import apply_modular_dashboard_security_headers

def _connect_only_to_loopback(sock, address):
    host = address[0] if isinstance(address, tuple) else address
    if host not in {"127.0.0.1", "::1", "localhost"}:
        raise OSError("gateway test may connect only to loopback")
    # Call the C implementation directly because test_panel intentionally
    # replaces socket.socket.connect process-wide with an external-I/O guard.
    return _socket.socket.connect(sock, address)


class Authority:
    def __init__(self):
        self.active_subject = "usr-test"
        self.session_version = 4
        self.account = "acct-a"
        self.permission = True
        self.permissions = {"sql-manager:view"}
        self.service = True
        self.plugin = True
        self.resource = True
        self.core_available = True
        self.calls = []
        self.revocations = []
        self.revoker_available = True

    def revoke_leases(self, broker_id, gateway_session_ref, reason):
        self.revocations.append((broker_id, gateway_session_ref, reason))
        return self.revoker_available

    def identity(self, subject, version, binding, role):
        self.calls.append("identity")
        if not self.core_available:
            raise RuntimeError("store unavailable")
        return subject == self.active_subject and version == self.session_version

    def membership(self, subject, account, role):
        self.calls.append("membership")
        return subject == self.active_subject and account == self.account

    def service_live(self, account, service, plugin):
        self.calls.append("service")
        return self.service and account == self.account and service == "service-id-a"

    def resolve_service(self, account, plugin, service_key):
        self.calls.append("resolve_service")
        if not self.service or account != self.account or service_key != "sql-manager.sql":
            return None
        return "service-id-a"

    def plugin_live(self, plugin):
        self.calls.append("plugin")
        return self.plugin and plugin == "sql-manager"

    def authorize(self, subject, role, account, permission, resource_id):
        self.calls.append("permission")
        return (self.permission and account == self.account
                and permission in self.permissions)

    def resource_live(self, account, plugin, service, resource_type, resource_id):
        self.calls.append("resource")
        return (self.resource and account == self.account and service == "service-id-a"
                and resource_id == "db-resource-a")


class ApplicationGatewayContractTests(unittest.TestCase):
    def setUp(self):
        self.temp = tempfile.TemporaryDirectory()
        self.addCleanup(self.temp.cleanup)
        self.authority = Authority()
        self.now = datetime.now(timezone.utc)
        self.gateway_fingerprint = "a" * 64
        self.policy = GatewayTargetPolicy(
            gateway_id="gateway-lab", target_id="sql-manager.database",
            plugin_id="sql-manager", service_key="sql-manager.sql",
            permission="sql-manager:view", resource_type="database",
            allowed_origins=("https://db-gateway.example.test",),
            launch_origins=("https://core.example.test",),
            session_ttl_seconds=300)
        self.host = self._host()
        self.context = GatewaySessionContext(
            "usr-test", "binding-test", "acct-a", 4, "db-resource-a")

    def _host(self):
        return GatewayAuthorizationHost(
            Path(self.temp.name) / "gateway.sqlite3", policies=(self.policy,),
            certificate_gateway_ids={self.gateway_fingerprint: "gateway-lab"},
            identity_is_live=self.authority.identity,
            membership_is_live=self.authority.membership,
            resolve_service_id=self.authority.resolve_service,
            service_is_live=self.authority.service_live,
            plugin_is_live=self.authority.plugin_live,
            authorize=self.authority.authorize,
            resource_is_live=self.authority.resource_live,
            broker_lease_revoker=self.authority.revoke_leases,
            clock=lambda: self.now)

    def _activate_binding(self):
        self.host.activate_binding(session_binding=self.context.session_binding,
            subject_id=self.context.subject_id, role=self.context.role,
            session_version=self.context.session_version, account_id=self.context.account_id)

    def _login(self):
        self._activate_binding()
        handoff = self.host.create_handoff(
            gateway_id="gateway-lab", target_id="sql-manager.database",
            context=self.context, origin="https://db-gateway.example.test")
        result = self.host.exchange_handoff(
            peer_certificate_sha256=self.gateway_fingerprint,
            target_id="sql-manager.database", code=handoff["code"],
            origin="https://db-gateway.example.test")
        return result["session_handle"], handoff["code"]

    def test_host_owned_sql_policy_uses_declared_service_permission_and_broker(self):
        instance = Path(self.temp.name) / "instance"
        instance.mkdir()
        config = {
            "format": 1,
            "gateways": [{
                "gateway_id": "gateway-sql", "certificate_sha256": "a" * 64,
                "target_id": "sql-manager.database", "plugin_id": "sql-manager",
                "service_key": "sql-manager.sql", "permission": "sql-manager:view",
                "resource_type": "database", "allowed_origins": ["https://db.example.test"],
                "launch_origins": ["https://core.example.test"],
                "gateway_path": "/application-gateway/sql-manager",
                "broker_id": "sql-manager-broker",
            }],
            "brokers": [{"broker_id": "sql-manager-broker", "certificate_sha256": "b" * 64}],
        }
        (instance / "application-gateway.json").write_text(json.dumps(config), encoding="utf-8")
        manifest = types.SimpleNamespace(
            name="sql-manager", services=("sql-manager.sql",),
            permissions=("sql-manager:view", "sql-manager:sql-write"),
            resource_types=({"id": "database"},))
        host = load_standalone_gateway_host(
            instance_root=instance, administration=types.SimpleNamespace(),
            auth_store=types.SimpleNamespace(),
            plugin_manager=types.SimpleNamespace(sources={"sql-manager": types.SimpleNamespace(
                manifest=manifest)}), resource_registry=types.SimpleNamespace(),
            broker_lease_revoker=lambda *_args: True)
        self.assertEqual(host.policies[("gateway-sql", "sql-manager.database")].service_key,
                         "sql-manager.sql")
        self.assertEqual(host.policies[("gateway-sql", "sql-manager.database")].permission,
                         "sql-manager:view")
        self.assertEqual(host.broker_certificates, {"b" * 64: "sql-manager-broker"})

    def test_loader_requires_all_additive_permissions_in_manifest(self):
        instance = Path(self.temp.name) / "write-policy-preflight"
        instance.mkdir()
        config = {"format": 1, "gateways": [{
            "gateway_id": "gateway-sql", "certificate_sha256": "a" * 64,
            "target_id": "sql-manager.database.write", "plugin_id": "sql-manager",
            "service_key": "sql-manager.sql", "permission": "sql-manager:sql-write",
            "required_permissions": ["sql-manager:view"],
            "resource_type": "database", "allowed_origins": ["https://db.example.test"],
            "launch_origins": ["https://core.example.test"],
        }]}
        (instance / "application-gateway.json").write_text(json.dumps(config), encoding="utf-8")
        manifest = types.SimpleNamespace(
            name="sql-manager", services=("sql-manager.sql",),
            permissions=("sql-manager:view", "sql-manager:sql-write"),
            resource_types=({"id": "database"},))
        host = load_standalone_gateway_host(
            instance_root=instance, administration=types.SimpleNamespace(),
            auth_store=types.SimpleNamespace(),
            plugin_manager=types.SimpleNamespace(sources={"sql-manager": types.SimpleNamespace(
                manifest=manifest)}), resource_registry=types.SimpleNamespace())
        policy = host.policies[("gateway-sql", "sql-manager.database.write")]
        self.assertEqual(policy.permission, "sql-manager:sql-write")
        self.assertEqual(policy.required_permissions, ("sql-manager:view",))
        manifest.permissions = ("sql-manager:sql-write",)
        with self.assertRaises(GatewayContractError):
            load_standalone_gateway_host(
                instance_root=instance, administration=types.SimpleNamespace(),
                auth_store=types.SimpleNamespace(),
                plugin_manager=types.SimpleNamespace(sources={"sql-manager": types.SimpleNamespace(
                    manifest=manifest)}), resource_registry=types.SimpleNamespace())

    def test_gateway_write_policy_rechecks_view_and_write_permissions(self):
        write_policy = GatewayTargetPolicy(
            gateway_id="gateway-lab", target_id="sql-manager.database.write",
            plugin_id="sql-manager", service_key="sql-manager.sql",
            permission="sql-manager:sql-write", required_permissions=("sql-manager:view",),
            resource_type="database", allowed_origins=("https://db-gateway.example.test",),
            launch_origins=("https://core.example.test",), session_ttl_seconds=300)
        self.authority.permissions.add("sql-manager:sql-write")
        self.host.policies[("gateway-lab", write_policy.target_id)] = write_policy
        self._activate_binding()
        handoff = self.host.create_handoff(
            gateway_id="gateway-lab", target_id=write_policy.target_id,
            context=self.context, origin="https://db-gateway.example.test")
        self.assertTrue(handoff["code"])
        self.authority.permissions.remove("sql-manager:sql-write")
        with self.assertRaises(GatewayContractError):
            self.host.exchange_handoff(
                peer_certificate_sha256=self.gateway_fingerprint,
                target_id=write_policy.target_id, code=handoff["code"],
                origin="https://db-gateway.example.test")

    def test_gateway_write_policy_does_not_accept_missing_view_grant(self):
        policy = GatewayTargetPolicy(
            gateway_id="gateway-lab", target_id="sql-manager.database.write",
            plugin_id="sql-manager", service_key="sql-manager.sql",
            permission="sql-manager:sql-write", required_permissions=("sql-manager:view",),
            resource_type="database", allowed_origins=("https://db-gateway.example.test",),
            launch_origins=("https://core.example.test",))
        self.authority.permissions = {"sql-manager:sql-write"}
        self.host.policies[("gateway-lab", policy.target_id)] = policy
        self._activate_binding()
        with self.assertRaises(GatewayContractError):
            self.host.create_handoff(gateway_id="gateway-lab", target_id=policy.target_id,
                context=self.context, origin="https://db-gateway.example.test")

    def test_write_permission_revocation_blocks_next_request_and_revokes_broker_session(self):
        policy = GatewayTargetPolicy(
            gateway_id="gateway-lab", target_id="sql-manager.database.write",
            plugin_id="sql-manager", service_key="sql-manager.sql",
            permission="sql-manager:sql-write", required_permissions=("sql-manager:view",),
            resource_type="database", allowed_origins=("https://db-gateway.example.test",),
            launch_origins=("https://core.example.test",), broker_id="sql-manager-broker")
        self.authority.permissions.add("sql-manager:sql-write")
        self.host.policies[("gateway-lab", policy.target_id)] = policy
        self._activate_binding()
        handoff = self.host.create_handoff(gateway_id="gateway-lab",
            target_id=policy.target_id, context=self.context,
            origin="https://db-gateway.example.test")
        session = self.host.exchange_handoff(
            peer_certificate_sha256=self.gateway_fingerprint,
            target_id=policy.target_id, code=handoff["code"],
            origin="https://db-gateway.example.test")
        self.authority.permissions.remove("sql-manager:sql-write")
        denied = self.host.authorize(
            peer_certificate_sha256=self.gateway_fingerprint,
            request_=GatewayAuthorizationRequest(
                gateway_id="gateway-lab", request_id="request-write-revoke-0001",
                timestamp=int(self.now.timestamp()), session_handle=session["session_handle"],
                target_id=policy.target_id, method="GET", path="/",
                origin="https://db-gateway.example.test", resource_id="db-resource-a"))
        self.assertFalse(denied.allowed)
        self.assertEqual(denied.status, 403)
        self.assertEqual(self.authority.revocations[-1][0], "sql-manager-broker")

    def test_host_policy_rejection_reports_the_exact_manifest_mismatch(self):
        instance = Path(self.temp.name) / "policy-preflight"
        instance.mkdir()
        base = {
            "format": 1,
            "gateways": [{
                "gateway_id": "gateway-sql", "certificate_sha256": "a" * 64,
                "target_id": "sql-manager.database", "plugin_id": "sql-manager",
                "service_key": "sql-manager.sql", "permission": "sql-manager:view",
                "resource_type": "database", "allowed_origins": ["https://db.example.test"],
                "launch_origins": ["https://core.example.test"],
            }],
        }
        declared = types.SimpleNamespace(
            name="sql-manager", services=("sql-manager.sql",),
            permissions=("sql-manager:view",), resource_types=({"id": "database"},))
        cases = (
            ("plugin_not_in_composition", None),
            ("plugin_identity_mismatch", types.SimpleNamespace(
                name="other-plugin", services=declared.services,
                permissions=declared.permissions, resource_types=declared.resource_types)),
            ("service_not_declared", types.SimpleNamespace(
                name="sql-manager", services=(), permissions=declared.permissions,
                resource_types=declared.resource_types)),
            ("permission_not_declared", types.SimpleNamespace(
                name="sql-manager", services=declared.services, permissions=(),
                resource_types=declared.resource_types)),
            ("resource_not_declared", types.SimpleNamespace(
                name="sql-manager", services=declared.services,
                permissions=declared.permissions, resource_types=())),
        )
        for reason, manifest in cases:
            with self.subTest(reason=reason):
                (instance / "application-gateway.json").write_text(
                    json.dumps(base), encoding="utf-8")
                sources = ({} if manifest is None else {
                    "sql-manager": types.SimpleNamespace(manifest=manifest)})
                manager = types.SimpleNamespace(sources=sources)
                with self.assertRaises(GatewayContractError) as captured:
                    load_standalone_gateway_host(
                        instance_root=instance, administration=types.SimpleNamespace(),
                        auth_store=types.SimpleNamespace(), plugin_manager=manager,
                        resource_registry=types.SimpleNamespace())
                self.assertEqual(str(captured.exception.__cause__),
                                 "gateway_policy_" + reason)

    def test_gateway_v11_schema_keeps_v10_session_table_insert_compatible(self):
        db = sqlite3.connect(self.host.path)
        try:
            columns = [row[1] for row in db.execute("PRAGMA table_info(gateway_sessions)")]
            self.assertEqual(len(columns), 11)
            self.assertNotIn("session_ref", columns)
            db.execute("INSERT INTO gateway_sessions VALUES(?,?,?,?,?,?,?,?,?,?,NULL)",
                       ("d" * 64, "gateway-lab", "sql-manager.database", "usr-test",
                        "binding-test", 4, "acct-a", "db-resource-a", "client",
                        "2026-11-18T16:00:00+00:00"))
            db.rollback()
        finally:
            db.close()

    def _request(self, handle, request_id="request-id-00000001", **overrides):
        values = dict(gateway_id="gateway-lab", request_id=request_id,
                      timestamp=int(self.now.timestamp()), session_handle=handle,
                      target_id="sql-manager.database", method="GET", path="/",
                      origin="https://db-gateway.example.test", resource_id="db-resource-a")
        values.update(overrides)
        return self.host.authorize(peer_certificate_sha256=self.gateway_fingerprint,
                                   request_=GatewayAuthorizationRequest(**values))

    def test_live_authorization_rechecks_each_dimension_for_every_request(self):
        handle, _ = self._login()
        self.authority.calls.clear()
        self.assertTrue(self._request(handle).allowed)
        self.assertEqual(self.authority.calls,
                         ["identity", "membership", "resolve_service", "service", "plugin", "permission", "resource"])
        self.authority.calls.clear()
        self.assertTrue(self._request(handle, request_id="request-id-00000002").allowed)
        self.assertEqual(self.authority.calls.count("permission"), 1)
        self.assertEqual(self.authority.calls.count("resource"), 1)

    def test_one_time_handoff_replay_is_rejected(self):
        self._activate_binding()
        handoff = self.host.create_handoff(
            gateway_id="gateway-lab", target_id="sql-manager.database",
            context=self.context, origin="https://db-gateway.example.test")
        self.host.exchange_handoff(peer_certificate_sha256=self.gateway_fingerprint,
                                   target_id="sql-manager.database", code=handoff["code"],
                                   origin="https://db-gateway.example.test")
        with self.assertRaises(Exception):
            self.host.exchange_handoff(peer_certificate_sha256=self.gateway_fingerprint,
                                       target_id="sql-manager.database", code=handoff["code"],
                                       origin="https://db-gateway.example.test")

    def test_launch_document_uses_external_script_and_preserves_strict_csp(self):
        self._activate_binding()
        app = Flask("gateway-launch-csp-test")
        app.secret_key = "synthetic-test-secret-long-enough-for-flask"
        register_gateway_launch_route(
            app, self.host,
            context_from_session=lambda session_data, target_id, account_id, resource_id:
                self.context,
            csrf_validate=lambda: True)
        app.after_request(lambda response: apply_modular_dashboard_security_headers(
            response, endpoint=request.endpoint))
        browser = app.test_client()

        with self.assertLogs(app.logger, level="WARNING") as launch_logs:
            response = browser.post(
                "/dashboard/application-gateway/launch/sql-manager.database",
                data={"account_id": "acct-a", "resource_id": "db-resource-a"},
                headers={"Origin": "https://core.example.test"})
        self.assertEqual(response.status_code, 200)
        self.assertIn("origin_state=exact origin=https://core.example.test",
                      "\n".join(launch_logs.output))
        html = response.get_data(as_text=True)
        csp = response.headers["Content-Security-Policy"]
        self.assertIn('src="/dashboard/application-gateway/handoff.js"', html)
        self.assertNotRegex(html, r"<script(?:\s[^>]*)?>[^<]+</script>")
        self.assertIn("script-src 'self'", csp)
        self.assertIn("form-action https://db-gateway.example.test", csp)
        self.assertNotIn("unsafe-inline", csp)
        self.assertEqual(response.headers["Cache-Control"], "no-store")
        self.assertEqual(response.headers["Referrer-Policy"], "strict-origin")
        request_id = response.headers["X-Atlas-Request-ID"]
        self.assertRegex(request_id, r"^[a-f0-9]{24}$")
        self.assertIn(f'name="request_id" value="{request_id}"', html)
        self.assertIn('method="post"', html)

        script = browser.get("/dashboard/application-gateway/handoff.js")
        self.assertEqual(script.status_code, 200)
        self.assertIn("application/javascript", script.mimetype)
        self.assertIn("HTMLFormElement.prototype.submit.call(form)",
                      script.get_data(as_text=True))
        self.assertNotIn("code", script.get_data(as_text=True))
        self.assertEqual(script.headers["Cache-Control"], "no-store")

        denied_app = Flask("gateway-launch-csp-denied-test")
        denied_app.secret_key = app.secret_key
        register_gateway_launch_route(
            denied_app, self.host,
            context_from_session=lambda *_args: self.context,
            csrf_validate=lambda: False)
        denied_app.after_request(lambda result: apply_modular_dashboard_security_headers(
            result, endpoint=request.endpoint))
        denied = denied_app.test_client().post(
            "/dashboard/application-gateway/launch/sql-manager.database")
        self.assertEqual(denied.status_code, 400)
        self.assertEqual(denied.headers["Referrer-Policy"], "no-referrer")
        self.assertIn("form-action 'self'", denied.headers["Content-Security-Policy"])

    def test_launch_form_handoff_remains_single_use(self):
        self._activate_binding()
        app = Flask("gateway-launch-one-time-test")
        app.secret_key = "synthetic-test-secret-long-enough-for-flask"
        register_gateway_launch_route(
            app, self.host,
            context_from_session=lambda *_args: self.context,
            csrf_validate=lambda: True)
        browser = app.test_client()
        response = browser.post(
            "/dashboard/application-gateway/launch/sql-manager.database",
            data={"account_id": "acct-a", "resource_id": "db-resource-a"})
        code = re.search(r'name="code" value="([^"]+)"',
                         response.get_data(as_text=True)).group(1)
        self.host.exchange_handoff(peer_certificate_sha256=self.gateway_fingerprint,
                                   target_id="sql-manager.database", code=code,
                                   origin="https://db-gateway.example.test")
        with self.assertRaises(Exception):
            self.host.exchange_handoff(peer_certificate_sha256=self.gateway_fingerprint,
                                       target_id="sql-manager.database", code=code,
                                       origin="https://db-gateway.example.test")

    def test_future_requests_fail_closed_on_revocation_or_state_changes(self):
        handle, _ = self._login()
        scenarios = (
            ("permission", False), ("account", "acct-b"), ("service", False),
            ("resource", False), ("plugin", False),
        )
        for name, value in scenarios:
            with self.subTest(name=name):
                setattr(self.authority, name, value)
                result = self._request(handle, request_id="request-id-" + name.ljust(16, "x"))
                self.assertFalse(result.allowed)
                setattr(self.authority, name, True if name != "account" else "acct-a")

    def test_wrong_resource_account_and_untrusted_gateway_are_denied(self):
        handle, _ = self._login()
        self.assertFalse(self._request(handle, request_id="request-id-resource0001",
                                       resource_id="db-resource-b").allowed)
        context = GatewaySessionContext("usr-test", "binding-test", "acct-b", 4,
                                        "db-resource-b")
        with self.assertRaises(Exception):
            self.host.create_handoff(gateway_id="gateway-lab", target_id="sql-manager.database",
                                     context=context, origin="https://db-gateway.example.test")
        self.assertFalse(self.host.authorize(
            peer_certificate_sha256="b" * 64,
            request_=GatewayAuthorizationRequest(
                "gateway-lab", "request-id-untrusted001", int(self.now.timestamp()),
                handle, "sql-manager.database", "GET", "/", "https://db-gateway.example.test",
                "db-resource-a")).allowed)

    def test_replay_expiry_and_core_failure_deny(self):
        handle, _ = self._login()
        first = self._request(handle, request_id="request-id-replay0000001")
        replay = self._request(handle, request_id="request-id-replay0000001")
        self.assertTrue(first.allowed)
        self.assertFalse(replay.allowed)
        self.now += timedelta(minutes=6)
        self.assertFalse(self._request(handle, request_id="request-id-expired0001").allowed)
        self.now -= timedelta(minutes=6)
        self.authority.core_available = False
        self.assertFalse(self._request(handle, request_id="request-id-corefailed01").allowed)

    def test_logout_binding_revokes_all_gateway_sessions(self):
        first, _ = self._login()
        second, _ = self._login()
        self.assertEqual(self.host.revoke_binding("binding-test"), 2)
        self.assertFalse(self._request(first, request_id="request-id-afterlogout1").allowed)
        self.assertFalse(self._request(second, request_id="request-id-afterlogout2").allowed)

    def test_selected_account_change_immediately_invalidates_existing_handles(self):
        handle, _ = self._login()
        self.host.change_binding_account("binding-test", "acct-b")
        self.assertFalse(self._request(handle, request_id="request-id-accountchange1").allowed)

    def test_invalid_origin_method_path_and_stale_timestamp_deny(self):
        handle, _ = self._login()
        self.assertFalse(self._request(handle, request_id="request-id-method00001",
                                       method="TRACE").allowed)
        self.assertFalse(self._request(handle, request_id="request-id-path0000001",
                                       path="/../etc/passwd").allowed)
        self.assertFalse(self._request(handle, request_id="request-id-origin00001",
                                       origin="https://attacker.example").allowed)
        self.assertFalse(self._request(handle, request_id="request-id-stale000001",
                                       timestamp=int((self.now - timedelta(minutes=5)).timestamp())).allowed)

    def test_broker_receipt_is_one_use_bound_to_live_session_and_resource(self):
        self.policy = GatewayTargetPolicy(
            gateway_id="gateway-lab", target_id="sql-manager.database",
            plugin_id="sql-manager", service_key="sql-manager.sql",
            permission="sql-manager:view", resource_type="database",
            allowed_origins=("https://db-gateway.example.test",),
            launch_origins=("https://core.example.test",), broker_id="sql-manager-broker")
        self.host.policies = {("gateway-lab", "sql-manager.database"): self.policy}
        broker_fingerprint = "c" * 64
        self.host.broker_certificates = {broker_fingerprint: "sql-manager-broker"}
        handle, _ = self._login()
        result = self._request(handle)
        self.assertTrue(result.allowed)
        self.assertEqual(result.service_id, "service-id-a")
        self.assertRegex(result.broker_receipt, r"^[A-Za-z0-9_-]{40,128}$")
        claims = self.host.redeem_broker_receipt(
            peer_certificate_sha256=broker_fingerprint, receipt=result.broker_receipt)
        self.assertEqual((claims["plugin_id"], claims["service_key"],
                          claims["service_id"], claims["permission"],
                          claims["resource_type"], claims["resource_id"]),
                         ("sql-manager", "sql-manager.sql", "service-id-a",
                          "sql-manager:view", "database", "db-resource-a"))
        self.assertNotIn("session_binding", claims)
        with self.assertRaises(Exception):
            self.host.redeem_broker_receipt(
                peer_certificate_sha256=broker_fingerprint, receipt=result.broker_receipt)

    def test_logout_and_permission_revocation_call_broker_synchronously(self):
        self.policy = GatewayTargetPolicy(
            gateway_id="gateway-lab", target_id="sql-manager.database",
            plugin_id="sql-manager", service_key="sql-manager.sql",
            permission="sql-manager:view", resource_type="database",
            allowed_origins=("https://db-gateway.example.test",),
            launch_origins=("https://core.example.test",), broker_id="sql-manager-broker")
        self.host.policies = {("gateway-lab", "sql-manager.database"): self.policy}
        handle, _ = self._login()
        self.authority.permission = False
        denied = self._request(handle, request_id="request-id-revoke-grant-001")
        self.assertFalse(denied.allowed)
        self.assertEqual(self.authority.revocations[-1][0], "sql-manager-broker")
        self.assertEqual(self.authority.revocations[-1][2], "authorization_revoked")
        self.authority.permission = True
        second_handle, _ = self._login()
        self.host.revoke_binding("binding-test")
        self.assertEqual(self.authority.revocations[-1][2], "core_session_revoked")
        self.assertFalse(self._request(second_handle,
                                       request_id="request-id-after-revoke-001").allowed)

    def test_failed_synchronous_revoke_is_durable_and_retryable(self):
        self.policy = GatewayTargetPolicy(
            gateway_id="gateway-lab", target_id="sql-manager.database",
            plugin_id="sql-manager", service_key="sql-manager.sql",
            permission="sql-manager:view", resource_type="database",
            allowed_origins=("https://db-gateway.example.test",),
            launch_origins=("https://core.example.test",), broker_id="sql-manager-broker")
        self.host.policies = {("gateway-lab", "sql-manager.database"): self.policy}
        handle, _ = self._login()
        self.authority.revoker_available = False
        self.authority.permission = False
        self.assertFalse(self._request(handle,
            request_id="request-id-revoke-outbox-001").allowed)
        db = sqlite3.connect(self.host.path)
        try:
            row = db.execute("SELECT attempts,completed_at FROM gateway_broker_revocations ").fetchone()
        finally:
            db.close()
        self.assertEqual(row, (1, None))
        self.authority.revoker_available = True
        self.assertEqual(self.host.retry_pending_broker_revocations(), 1)
        self.assertEqual(self.host.retry_pending_broker_revocations(), 0)

    def test_broker_receipt_revalidates_permission_and_expires(self):
        self.policy = GatewayTargetPolicy(
            gateway_id="gateway-lab", target_id="sql-manager.database",
            plugin_id="sql-manager", service_key="sql-manager.sql",
            permission="sql-manager:view", resource_type="database",
            allowed_origins=("https://db-gateway.example.test",),
            launch_origins=("https://core.example.test",), broker_id="sql-manager-broker")
        self.host.policies = {("gateway-lab", "sql-manager.database"): self.policy}
        broker_fingerprint = "c" * 64
        self.host.broker_certificates = {broker_fingerprint: "sql-manager-broker"}
        handle, _ = self._login()
        result = self._request(handle, request_id="request-id-broker-revoke-1")
        self.authority.permission = False
        with self.assertRaises(Exception):
            self.host.redeem_broker_receipt(
                peer_certificate_sha256=broker_fingerprint, receipt=result.broker_receipt)
        self.authority.permission = True
        result = self._request(handle, request_id="request-id-broker-expiry-1")
        self.now += timedelta(seconds=16)
        with self.assertRaises(Exception):
            self.host.redeem_broker_receipt(
                peer_certificate_sha256=broker_fingerprint, receipt=result.broker_receipt)

    def test_http_gateway_revalidates_per_request_and_preserves_upstream_csrf(self):
        try:
            from cryptography import x509
            from cryptography.hazmat.primitives import hashes, serialization
            from cryptography.hazmat.primitives.asymmetric import rsa
            from cryptography.x509.oid import NameOID, ExtendedKeyUsageOID
        except ImportError:
            self.skipTest("cryptography dependency unavailable in test environment")

        certdir = Path(self.temp.name) / "certificates"
        certdir.mkdir()
        ca_key = rsa.generate_private_key(public_exponent=65537, key_size=2048)
        ca_name = x509.Name([x509.NameAttribute(NameOID.COMMON_NAME, "Atlas test CA")])
        ca_cert = (x509.CertificateBuilder().subject_name(ca_name).issuer_name(ca_name)
                   .public_key(ca_key.public_key()).serial_number(x509.random_serial_number())
                   .not_valid_before(datetime.now(timezone.utc) - timedelta(minutes=1))
                   .not_valid_after(datetime.now(timezone.utc) + timedelta(days=1))
                   .add_extension(x509.BasicConstraints(ca=True, path_length=None), critical=True)
                   .sign(ca_key, hashes.SHA256()))
        ca_path = certdir / "ca.pem"
        ca_path.write_bytes(ca_cert.public_bytes(serialization.Encoding.PEM))

        def issue(name, *, client=False):
            key = rsa.generate_private_key(public_exponent=65537, key_size=2048)
            subject = x509.Name([x509.NameAttribute(NameOID.COMMON_NAME, name)])
            builder = (x509.CertificateBuilder().subject_name(subject).issuer_name(ca_name)
                       .public_key(key.public_key()).serial_number(x509.random_serial_number())
                       .not_valid_before(datetime.now(timezone.utc) - timedelta(minutes=1))
                       .not_valid_after(datetime.now(timezone.utc) + timedelta(days=1)))
            if client:
                builder = builder.add_extension(x509.ExtendedKeyUsage([ExtendedKeyUsageOID.CLIENT_AUTH]), critical=False)
            else:
                from ipaddress import ip_address
                builder = builder.add_extension(x509.SubjectAlternativeName([x509.IPAddress(ip_address("127.0.0.1"))]), critical=False)
            cert = builder.sign(ca_key, hashes.SHA256())
            key_path, cert_path = certdir / (name + ".key"), certdir / (name + ".pem")
            key_path.write_bytes(key.private_bytes(serialization.Encoding.PEM,
                serialization.PrivateFormat.TraditionalOpenSSL, serialization.NoEncryption()))
            cert_path.write_bytes(cert.public_bytes(serialization.Encoding.PEM))
            fingerprint = cert.fingerprint(hashes.SHA256()).hex()
            return str(cert_path), str(key_path), fingerprint

        host_cert, host_key, _ = issue("host")
        client_cert, client_key, gateway_fp = issue("gateway", client=True)
        broker_cert, broker_key, broker_fp = issue("sql-manager-broker", client=True)
        unapproved_cert, unapproved_key, _ = issue("unapproved-edge", client=True)
        gateway_cert, gateway_key, _ = issue("browser-gateway")
        self.gateway_fingerprint = gateway_fp
        self.host.certificates = {gateway_fp: "gateway-lab"}
        self.host.broker_certificates = {broker_fp: "sql-manager-broker"}
        self.host.policies = {("gateway-lab", "sql-manager.database"): self.policy}
        host_app = create_gateway_authorization_app(self.host)
        host_app.add_url_rule("/private-health", "private_health",
                              lambda: ("private-mtls-ok", 200), methods=["GET"])
        host_app.add_url_rule("/private-scheme", "private_scheme",
                              lambda: (request.scheme, 200), methods=["GET"])
        host_app.add_url_rule("/private/<path:subpath>", "private_subpath",
                              lambda subpath: ("private-mtls:" + subpath, 200),
                              methods=["GET"])
        host_server = create_mtls_server(host_app, host="127.0.0.1", port=0,
            certificate=host_cert, private_key=host_key, client_ca=ca_path,
            client_certificate_fingerprints={gateway_fp, broker_fp}, protect_all_routes=True)
        host_thread = threading.Thread(target=host_server.serve_forever, daemon=True)
        host_thread.start()
        self.addCleanup(host_server.shutdown)
        self.addCleanup(host_thread.join, 3)
        host_origin = f"https://127.0.0.1:{host_server.server_port}"
        self.assertEqual(requests.get(host_origin + "/private-health", verify=str(ca_path),
                                      cert=(client_cert, client_key), timeout=5).status_code, 200)
        self.assertEqual(requests.get(host_origin + "/private-scheme", verify=str(ca_path),
                                      cert=(client_cert, client_key), timeout=5).text,
                         "https")
        dynamic_response = requests.get(host_origin + "/private/health/check",
            verify=str(ca_path), cert=(client_cert, client_key), timeout=5)
        self.assertEqual((dynamic_response.status_code, dynamic_response.text),
                         (200, "private-mtls:health/check"))
        self.assertEqual(requests.get(host_origin + "/private-health", verify=str(ca_path),
                                      cert=(unapproved_cert, unapproved_key),
                                      timeout=5).status_code, 401)
        with self.assertRaises(requests.exceptions.RequestException):
            requests.get(host_origin + "/private-health", verify=str(ca_path), timeout=5)

        protected = Flask("synthetic-phpmyadmin")
        observed_receipts = []
        observed_cookies = []

        @protected.get("/")
        def protected_index():
            observed_cookies.append(dict(request.cookies))
            response = protected.make_response("|".join((
                "pma-index", request.headers.get("X-Atlas-Subject-ID", ""),
                request.headers.get("X-Atlas-Account-ID", ""),
                request.headers.get("X-Atlas-Resource-ID", ""),
                request.headers.get("X-Atlas-Permission", ""),
                request.headers.get("X-Atlas-Service-ID", ""),
                ",".join(sorted(request.cookies.keys())))))
            receipt = request.headers.get("X-Atlas-Authorization-Receipt")
            if receipt:
                observed_receipts.append(receipt)
            response.set_cookie("pma_csrf", "native-token", httponly=True)
            return response

        @protected.get("/marker/<value>")
        def protected_set_marker(value):
            response = protected.make_response("set")
            response.set_cookie("pma_marker", value, httponly=True)
            return response

        @protected.get("/ajax-json")
        def protected_ajax_json():
            from flask import jsonify
            return jsonify(success=True, message="synthetic-ajax-response")

        @protected.get("/ajax-json-gzip")
        def protected_ajax_json_gzip():
            import gzip
            from flask import Response
            body = gzip.compress(b'{"success":true,"message":"synthetic-gzip-response"}')
            response = Response(body, status=200, content_type="application/json")
            response.headers["Content-Encoding"] = "gzip"
            response.headers["Content-Length"] = str(len(body))
            return response

        @protected.get("/marker")
        def protected_get_marker():
            return request.cookies.get("pma_marker", "missing")

        @protected.get("/redirect")
        def protected_redirect():
            from flask import redirect
            return redirect(f"http://127.0.0.1:{upstream.server_port}/next", code=302)

        @protected.get("/signon-redirect")
        def protected_signon_redirect():
            from flask import redirect
            return redirect(origin + "/application-gateway/sql-manager/"
                            "atlas-signon/signon_login.php?step=login#form", code=302)

        @protected.get("/other-target-redirect")
        def protected_other_target_redirect():
            from flask import redirect
            return redirect(origin + "/application-gateway/demo/resource", code=302)

        @protected.get("/atlas-signon/signon_login.php")
        def protected_signon_login():
            return ("synthetic-signon-login:" +
                    ("cookie-present" if request.cookies.get("AtlasPmaSignon")
                     else "cookie-missing"), 200)

        @protected.get("/set-signon-cookie")
        def protected_set_signon_cookie():
            response = protected.make_response("signon-cookie-set")
            response.set_cookie("AtlasPmaSignon", "synthetic-session-cookie",
                                path="/application-gateway/sql-manager",
                                secure=True, httponly=True, samesite="Strict")
            return response

        @protected.get("/slow")
        def protected_slow():
            import time
            time.sleep(1.0)
            return "late-response", 200

        @protected.post("/submit")
        def protected_post():
            if (request.cookies.get("pma_csrf") != "native-token"
                    or request.form.get("csrf") != "native-token"
                    or "atlas_gateway_session" in request.cookies
                    or "session" in request.cookies):
                return "csrf-denied", 400
            return "native-csrf-accepted", 200

        upstream = make_server("127.0.0.1", 0, protected, threaded=True)
        upstream_thread = threading.Thread(target=upstream.serve_forever, daemon=True)
        upstream_thread.start()
        self.addCleanup(upstream.shutdown)
        self.addCleanup(upstream_thread.join, 3)

        gateway_port = 0
        origin = f"https://127.0.0.1:{gateway_port}"
        # Reserve then release an ephemeral port so the fixed origin is known
        # before app construction; test-only local bind avoids public exposure.
        import socket
        port_probe = socket.socket()
        port_probe.bind(("127.0.0.1", 0))
        gateway_port = port_probe.getsockname()[1]
        port_probe.close()
        origin = f"https://127.0.0.1:{gateway_port}"
        self.policy = GatewayTargetPolicy(
            gateway_id="gateway-lab", target_id="sql-manager.database",
            plugin_id="sql-manager", service_key="sql-manager.sql",
            permission="sql-manager:view", resource_type="database",
            allowed_origins=(origin,), launch_origins=("https://core.example.test",),
            gateway_path="/application-gateway/sql-manager",
            session_ttl_seconds=300, broker_id="sql-manager-broker")
        write_policy = GatewayTargetPolicy(
            gateway_id="gateway-lab", target_id="sql-manager.database.write",
            plugin_id="sql-manager", service_key="sql-manager.sql",
            permission="sql-manager:sql-write", required_permissions=("sql-manager:view",),
            resource_type="database", allowed_origins=(origin,),
            launch_origins=("https://core.example.test",),
            gateway_path="/application-gateway/sql-manager-write",
            session_ttl_seconds=300, broker_id="sql-manager-broker")
        self.authority.permissions.add("sql-manager:sql-write")
        self.host.policies = {
            ("gateway-lab", "sql-manager.database"): self.policy,
            ("gateway-lab", "sql-manager.database.write"): write_policy,
        }
        proxy_db = Path(self.temp.name) / "proxy-sessions.sqlite3"
        gateway_app = create_gateway_proxy_app(
            target_upstreams={
                "sql-manager.database": f"http://127.0.0.1:{upstream.server_port}",
                "sql-manager.database.write": f"http://127.0.0.1:{upstream.server_port}",
                "atlas.synthetic-demo": f"http://127.0.0.1:{upstream.server_port}/separate-upstream",
            },
            target_origins={"sql-manager.database": origin,
                            "sql-manager.database.write": origin,
                            "atlas.synthetic-demo": origin},
            target_launch_origins={
                "sql-manager.database": ("https://core.example.test",),
                "sql-manager.database.write": ("https://core.example.test",),
                "atlas.synthetic-demo": ("https://core.example.test",),
            },
            target_base_paths={"sql-manager.database": "/application-gateway/sql-manager",
                               "sql-manager.database.write": "/application-gateway/sql-manager-write",
                               "atlas.synthetic-demo": "/application-gateway/demo"},
            host_authorize_url=f"https://127.0.0.1:{host_server.server_port}/application-gateway/v1",
            gateway_id="gateway-lab", certificate=client_cert, private_key=client_key,
            host_ca=str(ca_path), session_secret="synthetic-test-secret-32-bytes-long",
            session_database=proxy_db, request_timeout=0.5)
        gateway_server = make_server("127.0.0.1", gateway_port, gateway_app, threaded=True,
                                     ssl_context=(gateway_cert, gateway_key))
        gateway_thread = threading.Thread(target=gateway_server.serve_forever, daemon=True)
        gateway_thread.start()
        self.addCleanup(gateway_server.shutdown)
        self.addCleanup(gateway_thread.join, 3)

        self._activate_binding()
        launch = self.host.create_handoff(gateway_id="gateway-lab",
            target_id="sql-manager.database", context=self.context, origin=origin)
        with patch.object(socket.socket, "connect", _connect_only_to_loopback):
            browser = requests.Session()
            base = origin + "/application-gateway/sql-manager"
            with self.assertLogs(gateway_app.logger, level="WARNING") as captured:
                rejected = browser.post(base + "/__atlas/handoff",
                    data={"code": launch["code"], "target_id": "sql-manager.database",
                          "request_id": "0" * 24},
                    headers={"Origin": "https://attacker.example.test"},
                    verify=str(ca_path), timeout=5)
            self.assertEqual(rejected.status_code, 400)
            self.assertEqual(rejected.headers.get("X-Atlas-Request-ID"), "0" * 24)
            rejected_log = "\n".join(captured.output)
            self.assertIn("reason=gateway_launch_origin_not_allowlisted", rejected_log)
            self.assertIn("origin_state=different origin=https://attacker.example.test",
                          rejected_log)
            self.assertNotIn(launch["code"], rejected_log)
            self.assertNotIn("Cookie", rejected_log)
            with self.assertLogs(gateway_app.logger, level="WARNING") as captured:
                missing = browser.post(base + "/__atlas/handoff",
                    data={"code": launch["code"], "target_id": "sql-manager.database",
                          "request_id": "a" * 24}, verify=str(ca_path), timeout=5)
            self.assertEqual(missing.status_code, 400)
            missing_log = "\n".join(captured.output)
            self.assertIn("reason=gateway_launch_origin_missing", missing_log)
            self.assertIn("origin_state=missing origin=<missing>", missing_log)
            self.assertNotIn(launch["code"], missing_log)
            with self.assertLogs(gateway_app.logger, level="WARNING") as captured:
                opaque = browser.post(base + "/__atlas/handoff",
                    data={"code": launch["code"], "target_id": "sql-manager.database",
                          "request_id": "d" * 24}, headers={"Origin": "null"},
                    verify=str(ca_path), timeout=5)
            self.assertEqual(opaque.status_code, 400)
            opaque_log = "\n".join(captured.output)
            self.assertIn("reason=gateway_launch_origin_opaque", opaque_log)
            self.assertIn("origin_state=opaque origin=null", opaque_log)
            self.assertNotIn(launch["code"], opaque_log)
            with self.assertLogs(gateway_app.logger, level="WARNING") as captured:
                normalized = browser.post(base + "/__atlas/handoff",
                    data={"code": launch["code"], "target_id": "sql-manager.database",
                          "request_id": "b" * 24},
                    headers={"Origin": "HTTPS://CORE.EXAMPLE.TEST/"},
                    verify=str(ca_path), timeout=5)
            self.assertEqual(normalized.status_code, 400)
            normalized_log = "\n".join(captured.output)
            self.assertIn("reason=gateway_launch_origin_normalization_mismatch",
                          normalized_log)
            self.assertIn("origin_state=normalization_divergence", normalized_log)
            self.assertNotIn(launch["code"], normalized_log)
            with self.assertLogs(gateway_app.logger, level="WARNING") as captured:
                malformed = browser.post(base + "/__atlas/handoff",
                    data={"code": launch["code"], "target_id": "sql-manager.database",
                          "request_id": "c" * 24},
                    headers={"Origin": "https://private:credential@attacker.example.test/path?x=secret"},
                    verify=str(ca_path), timeout=5)
            self.assertEqual(malformed.status_code, 400)
            malformed_log = "\n".join(captured.output)
            self.assertIn("origin_state=invalid origin=<userinfo-redacted>", malformed_log)
            self.assertNotIn("credential", malformed_log)
            self.assertNotIn("secret", malformed_log)
            with self.assertLogs(gateway_app.logger, level="WARNING") as captured:
                mismatched = browser.post(base + "/__atlas/handoff",
                    data={"code": launch["code"], "target_id": "other.target",
                          "request_id": "1" * 24},
                    headers={"Origin": "https://core.example.test"},
                    verify=str(ca_path), timeout=5)
            self.assertEqual(mismatched.status_code, 400)
            self.assertIn("reason=gateway_target_id_mismatch", "\n".join(captured.output))
            self.assertNotIn(launch["code"], "\n".join(captured.output))
            with self.assertLogs(gateway_app.logger, level="INFO") as captured:
                response = browser.post(base + "/__atlas/handoff",
                    data={"code": launch["code"], "target_id": "sql-manager.database",
                          "request_id": "2" * 24},
                    headers={"Origin": "https://core.example.test"},
                    verify=str(ca_path), timeout=5, allow_redirects=False)
            self.assertEqual(response.status_code, 303)
            self.assertIn(
                "gateway_handoff_redeemed request_id=" + "2" * 24
                + " target_id=sql-manager.database origin_state=exact "
                  "origin=https://core.example.test",
                "\n".join(captured.output))
            self.assertEqual(response.headers.get("Location"), "/application-gateway/sql-manager/")
            self.assertNotIn(launch["code"], response.headers.get("Location", ""))
            gateway_cookie = browser.cookies.get("atlas_gateway_session")
            self.assertTrue(gateway_cookie)
            cookie = next(item for item in browser.cookies
                          if item.name == "atlas_gateway_session")
            self.assertTrue(cookie.secure)
            self.assertTrue(cookie.has_nonstandard_attr("HttpOnly"))
            self.assertEqual(cookie.get_nonstandard_attr("SameSite"), "Lax")
            # The demo and SQL targets share this public origin, so Flask's
            # single Gateway session cookie is scoped at /. The stored
            # session remains target-bound and cannot be reused on /demo.
            self.assertEqual(cookie.path, "/")
            response = browser.get(origin + response.headers["Location"],
                                   verify=str(ca_path), timeout=5)
            self.assertEqual(response.status_code, 200)
            self.assertIn("pma-index", response.text)
            ajax_json = browser.get(base + "/ajax-json", verify=str(ca_path), timeout=5)
            self.assertEqual(ajax_json.status_code, 200)
            self.assertEqual(ajax_json.raw.headers.getlist("Content-Type"), ["application/json"])
            self.assertEqual(ajax_json.json()["message"], "synthetic-ajax-response")
            ajax_gzip = browser.get(base + "/ajax-json-gzip", verify=str(ca_path), timeout=5)
            self.assertEqual(ajax_gzip.status_code, 200)
            self.assertEqual(ajax_gzip.headers.get("Content-Type"), "application/json")
            self.assertIsNone(ajax_gzip.headers.get("Content-Encoding"))
            self.assertEqual(int(ajax_gzip.headers["Content-Length"]), len(ajax_gzip.content))
            self.assertEqual(ajax_gzip.json()["message"], "synthetic-gzip-response")
            self.assertIn("usr-test|acct-a|db-resource-a|sql-manager:view",
                          response.text)
            self.assertIn("service-id-a", response.text)
            wrong_target = browser.get(origin + "/application-gateway/demo/",
                                       verify=str(ca_path), timeout=5)
            self.assertEqual(wrong_target.status_code, 401)
            browser.cookies.set("session", "atlas-core-session-secret",
                                domain="127.0.0.1", path="/", secure=True)
            response = browser.get(base + "/", verify=str(ca_path), timeout=5)
            self.assertEqual(response.status_code, 200)
            self.assertNotIn("session", observed_cookies[-1])
            self.assertNotIn("atlas_gateway_session", observed_cookies[-1])
            self.assertNotIn("broker_receipt", response.headers)
            self.assertTrue(observed_receipts)
            receipt = observed_receipts[-1]
            redeemed = requests.post(
                f"https://127.0.0.1:{host_server.server_port}/application-gateway/v1/receipts/redeem",
                json={"receipt": receipt}, verify=str(ca_path),
                cert=(broker_cert, broker_key), timeout=5)
            self.assertEqual(redeemed.status_code, 200)
            claims = redeemed.json()
            self.assertEqual((claims["service_key"], claims["service_id"],
                              claims["permission"], claims["resource_type"],
                              claims["resource_id"]),
                             ("sql-manager.sql", "service-id-a", "sql-manager:view",
                              "database", "db-resource-a"))
            self.assertNotIn("session_binding", claims)
            replayed = requests.post(
                f"https://127.0.0.1:{host_server.server_port}/application-gateway/v1/receipts/redeem",
                json={"receipt": receipt}, verify=str(ca_path),
                cert=(broker_cert, broker_key), timeout=5)
            self.assertEqual(replayed.status_code, 403)
            db = sqlite3.connect(proxy_db)
            try:
                stored_handle = db.execute("SELECT handle FROM gateway_browser_sessions LIMIT 1").fetchone()[0]
            finally:
                db.close()
            self.assertNotIn(stored_handle, browser.cookies.get("atlas_gateway_session", ""))
            spoofed = browser.get(base + "/", headers={
                "X-Atlas-Subject-ID": "usr-attacker",
                "X-Atlas-Account-ID": "acct-victim"},
                verify=str(ca_path), timeout=5)
            self.assertEqual(spoofed.status_code, 200)
            self.assertIn("usr-test|acct-a|db-resource-a|sql-manager:view",
                          spoofed.text)
            self.assertNotIn("usr-attacker", spoofed.text)
            outside_prefix = browser.get(origin + "/", verify=str(ca_path), timeout=5)
            self.assertEqual(outside_prefix.status_code, 401)
            response = browser.post(base + "/submit", data={"csrf": "native-token"},
                                    verify=str(ca_path), timeout=5)
            self.assertEqual(response.status_code, 200)
            self.assertEqual(response.text, "native-csrf-accepted")
            pma_cookie = next(item for item in browser.cookies
                              if item.name.endswith("_pma_csrf"))
            self.assertTrue(pma_cookie.secure)
            self.assertTrue(pma_cookie.has_nonstandard_attr("HttpOnly"))
            browser.get(base + "/marker/a", verify=str(ca_path), timeout=5)
            self.assertEqual(browser.get(base + "/marker", verify=str(ca_path),
                                         timeout=5).text, "a")
            other_browser = requests.Session()
            other_launch = self.host.create_handoff(gateway_id="gateway-lab",
                target_id="sql-manager.database", context=self.context, origin=origin)
            other_browser.post(base + "/__atlas/handoff",
                data={"code": other_launch["code"], "target_id": "sql-manager.database",
                      "request_id": "3" * 24},
                headers={"Origin": "https://core.example.test"}, verify=str(ca_path),
                timeout=5, allow_redirects=False)
            self.assertEqual(other_browser.get(base + "/marker", verify=str(ca_path),
                                               timeout=5).text, "missing")
            other_browser.get(base + "/marker/b", verify=str(ca_path), timeout=5)
            self.assertEqual(other_browser.get(base + "/marker", verify=str(ca_path),
                                               timeout=5).text, "b")
            self.assertEqual(browser.get(base + "/marker", verify=str(ca_path),
                                         timeout=5).text, "a")
            rejected_host = browser.get(base + "/", headers={"Host": "attacker.example"},
                                        verify=str(ca_path), timeout=5)
            self.assertEqual(rejected_host.status_code, 401)
            redirected = browser.get(base + "/redirect", allow_redirects=False,
                                     verify=str(ca_path), timeout=5)
            self.assertEqual(redirected.status_code, 302)
            self.assertEqual(redirected.headers.get("Location"), base + "/next")

            # phpMyAdmin's configured SignonURL is an absolute canonical URL
            # under the read mount. When launched under the write target, the
            # Gateway must keep the redirect in that target-bound mount.
            write_base = origin + "/application-gateway/sql-manager-write"
            write_browser = requests.Session()
            write_launch = self.host.create_handoff(
                gateway_id="gateway-lab", target_id="sql-manager.database.write",
                context=self.context, origin=origin)
            write_handoff = write_browser.post(
                write_base + "/__atlas/handoff",
                data={"code": write_launch["code"],
                      "target_id": "sql-manager.database.write",
                      "request_id": "4" * 24},
                headers={"Origin": "https://core.example.test"},
                verify=str(ca_path), timeout=5, allow_redirects=False)
            self.assertEqual(write_handoff.status_code, 303)
            self.assertEqual(write_handoff.headers.get("Location"),
                             "/application-gateway/sql-manager-write/")
            self.assertEqual(write_browser.get(origin + write_handoff.headers["Location"],
                                         verify=str(ca_path), timeout=5).status_code, 200)
            signon_redirect = write_browser.get(write_base + "/signon-redirect",
                                          verify=str(ca_path), timeout=5,
                                          allow_redirects=False)
            self.assertEqual(signon_redirect.status_code, 302)
            expected_signon = (write_base + "/atlas-signon/signon_login.php"
                               "?step=login#form")
            self.assertEqual(signon_redirect.headers.get("Location"), expected_signon)
            signon_page = write_browser.get(signon_redirect.headers["Location"],
                                      verify=str(ca_path), timeout=5)
            self.assertEqual((signon_page.status_code, signon_page.text),
                             (200, "synthetic-signon-login:cookie-missing"))
            set_cookie = write_browser.get(write_base + "/set-signon-cookie",
                                           verify=str(ca_path), timeout=5)
            self.assertEqual((set_cookie.status_code, set_cookie.text),
                             (200, "signon-cookie-set"))
            signon_cookie = next(item for item in write_browser.cookies
                                 if item.name.endswith("_AtlasPmaSignon"))
            self.assertEqual(signon_cookie.path,
                             "/application-gateway/sql-manager-write/")
            self.assertTrue(signon_cookie.secure)
            self.assertTrue(signon_cookie.has_nonstandard_attr("HttpOnly"))
            self.assertEqual(signon_cookie.get_nonstandard_attr("SameSite"), "Strict")
            signon_page = write_browser.get(
                write_base + "/atlas-signon/signon_login.php",
                verify=str(ca_path), timeout=5)
            self.assertEqual((signon_page.status_code, signon_page.text),
                             (200, "synthetic-signon-login:cookie-present"))
            other_redirect = write_browser.get(write_base + "/other-target-redirect",
                                         verify=str(ca_path), timeout=5,
                                         allow_redirects=False)
            self.assertEqual(other_redirect.status_code, 302)
            self.assertEqual(other_redirect.headers.get("Location"),
                             origin + "/application-gateway/demo/resource")

            timed_out = browser.get(base + "/slow", verify=str(ca_path), timeout=5)
            self.assertEqual(timed_out.status_code, 502)
            upstream.shutdown()
            upstream.server_close()
            failed_upstream = browser.get(base + "/", verify=str(ca_path), timeout=5)
            self.assertEqual(failed_upstream.status_code, 502)
            self.authority.permission = False
            response = browser.get(base + "/", verify=str(ca_path), timeout=5)
            self.assertEqual(response.status_code, 403)
            self.authority.permission = True
            host_server.shutdown()
            response = browser.get(base + "/", verify=str(ca_path), timeout=5)
            self.assertEqual(response.status_code, 503)
            gateway_server.shutdown()
            gateway_server.server_close()
            with self.assertRaises(requests.RequestException):
                requests.get(base + "/health", verify=str(ca_path), timeout=2)
        self.assertEqual(APPLICATION_GATEWAY_AUTHORIZATION_VERSION, "1.2.0")


if __name__ == "__main__":
    unittest.main()

