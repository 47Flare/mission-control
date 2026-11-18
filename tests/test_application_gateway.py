from __future__ import annotations

from datetime import datetime, timedelta, timezone
import hashlib
import os
import _socket
from pathlib import Path
import socket
import sqlite3
import tempfile
import threading
import unittest
from unittest.mock import patch

import requests
from flask import Flask, request
from werkzeug.serving import make_server

from core.application_gateway import (
    APPLICATION_GATEWAY_AUTHORIZATION_VERSION,
    GatewayAuthorizationHost,
    GatewayAuthorizationRequest,
    GatewaySessionContext,
    GatewayTargetPolicy,
    create_gateway_authorization_app,
    create_gateway_proxy_app,
    create_mtls_server,
)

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
        self.service = True
        self.plugin = True
        self.resource = True
        self.core_available = True
        self.calls = []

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
        if not self.service or account != self.account or service_key != "sql-manager.database":
            return None
        return "service-id-a"

    def plugin_live(self, plugin):
        self.calls.append("plugin")
        return self.plugin and plugin == "sql-manager"

    def authorize(self, subject, role, account, permission, resource_id):
        self.calls.append("permission")
        return self.permission and account == self.account and permission == "sql-manager:database_access"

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
            plugin_id="sql-manager", service_key="sql-manager.database",
            permission="sql-manager:database_access", resource_type="database",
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
        unapproved_cert, unapproved_key, _ = issue("unapproved-edge", client=True)
        gateway_cert, gateway_key, _ = issue("browser-gateway")
        self.gateway_fingerprint = gateway_fp
        self.host.certificates = {gateway_fp: "gateway-lab"}
        self.host.policies = {("gateway-lab", "sql-manager.database"): self.policy}
        host_app = create_gateway_authorization_app(self.host)
        host_app.add_url_rule("/private-health", "private_health",
                              lambda: ("private-mtls-ok", 200), methods=["GET"])
        host_app.add_url_rule("/private/<path:subpath>", "private_subpath",
                              lambda subpath: ("private-mtls:" + subpath, 200),
                              methods=["GET"])
        host_server = create_mtls_server(host_app, host="127.0.0.1", port=0,
            certificate=host_cert, private_key=host_key, client_ca=ca_path,
            client_certificate_fingerprints={gateway_fp}, protect_all_routes=True)
        host_thread = threading.Thread(target=host_server.serve_forever, daemon=True)
        host_thread.start()
        self.addCleanup(host_server.shutdown)
        self.addCleanup(host_thread.join, 3)
        host_origin = f"https://127.0.0.1:{host_server.server_port}"
        self.assertEqual(requests.get(host_origin + "/private-health", verify=str(ca_path),
                                      cert=(client_cert, client_key), timeout=5).status_code, 200)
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

        @protected.get("/")
        def protected_index():
            response = protected.make_response("|".join((
                "pma-index", request.headers.get("X-Atlas-Subject-ID", ""),
                request.headers.get("X-Atlas-Account-ID", ""),
                request.headers.get("X-Atlas-Resource-ID", ""),
                request.headers.get("X-Atlas-Permission", ""))))
            response.set_cookie("pma_csrf", "native-token", httponly=True)
            return response

        @protected.get("/redirect")
        def protected_redirect():
            from flask import redirect
            return redirect(f"http://127.0.0.1:{upstream.server_port}/next", code=302)

        @protected.get("/slow")
        def protected_slow():
            import time
            time.sleep(1.0)
            return "late-response", 200

        @protected.post("/submit")
        def protected_post():
            if (request.cookies.get("pma_csrf") != "native-token"
                    or request.form.get("csrf") != "native-token"
                    or "atlas_gateway_session" in request.cookies):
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
            plugin_id="sql-manager", service_key="sql-manager.database",
            permission="sql-manager:database_access", resource_type="database",
            allowed_origins=(origin,), launch_origins=("https://core.example.test",),
            gateway_path="/application-gateway/sql-manager",
            session_ttl_seconds=300)
        self.host.policies = {("gateway-lab", "sql-manager.database"): self.policy}
        proxy_db = Path(self.temp.name) / "proxy-sessions.sqlite3"
        gateway_app = create_gateway_proxy_app(
            target_upstreams={"sql-manager.database": f"http://127.0.0.1:{upstream.server_port}"},
            target_origins={"sql-manager.database": origin},
            target_launch_origins={"sql-manager.database": ("https://core.example.test",)},
            target_base_paths={"sql-manager.database": "/application-gateway/sql-manager"},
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
            rejected = browser.post(base + "/__atlas/handoff",
                data={"code": launch["code"], "target_id": "sql-manager.database"},
                headers={"Origin": "https://attacker.example.test"},
                verify=str(ca_path), timeout=5)
            self.assertEqual(rejected.status_code, 400)
            response = browser.post(base + "/__atlas/handoff",
                data={"code": launch["code"], "target_id": "sql-manager.database"},
                headers={"Origin": "https://core.example.test"},
                verify=str(ca_path), timeout=5, allow_redirects=False)
            self.assertEqual(response.status_code, 303)
            self.assertEqual(response.headers.get("Location"), "/application-gateway/sql-manager/")
            self.assertNotIn(launch["code"], response.headers.get("Location", ""))
            gateway_cookie = browser.cookies.get("atlas_gateway_session")
            self.assertTrue(gateway_cookie)
            cookie = next(item for item in browser.cookies
                          if item.name == "atlas_gateway_session")
            self.assertTrue(cookie.secure)
            self.assertTrue(cookie.has_nonstandard_attr("HttpOnly"))
            self.assertEqual(cookie.get_nonstandard_attr("SameSite"), "Lax")
            self.assertEqual(cookie.path, "/application-gateway/sql-manager/")
            response = browser.get(origin + response.headers["Location"],
                                   verify=str(ca_path), timeout=5)
            self.assertEqual(response.status_code, 200)
            self.assertIn("pma-index", response.text)
            self.assertIn("usr-test|acct-a|db-resource-a|sql-manager:database_access",
                          response.text)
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
            self.assertIn("usr-test|acct-a|db-resource-a|sql-manager:database_access",
                          spoofed.text)
            self.assertNotIn("usr-attacker", spoofed.text)
            outside_prefix = browser.get(origin + "/", verify=str(ca_path), timeout=5)
            self.assertEqual(outside_prefix.status_code, 401)
            response = browser.post(base + "/submit", data={"csrf": "native-token"},
                                    verify=str(ca_path), timeout=5)
            self.assertEqual(response.status_code, 200)
            self.assertEqual(response.text, "native-csrf-accepted")
            pma_cookie = next(item for item in browser.cookies if item.name == "pma_csrf")
            self.assertTrue(pma_cookie.secure)
            self.assertTrue(pma_cookie.has_nonstandard_attr("HttpOnly"))
            rejected_host = browser.get(base + "/", headers={"Host": "attacker.example"},
                                        verify=str(ca_path), timeout=5)
            self.assertEqual(rejected_host.status_code, 401)
            redirected = browser.get(base + "/redirect", allow_redirects=False,
                                     verify=str(ca_path), timeout=5)
            self.assertEqual(redirected.status_code, 302)
            self.assertEqual(redirected.headers.get("Location"), base + "/next")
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
        self.assertEqual(APPLICATION_GATEWAY_AUTHORIZATION_VERSION, "1.0.0")


if __name__ == "__main__":
    unittest.main()
