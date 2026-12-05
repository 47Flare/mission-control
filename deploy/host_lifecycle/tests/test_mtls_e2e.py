"""Isolated three-hop Core → DevOps Gateway → host mTLS integration test."""
from contextlib import contextmanager
from datetime import datetime, timedelta, timezone
import http.client
import ipaddress
import json
import socket
import sqlite3
import tempfile
import threading
import unittest
from pathlib import Path
from urllib.error import URLError
from urllib.request import build_opener, HTTPSHandler
import ssl

from cryptography import x509
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey
from cryptography.x509.oid import ExtendedKeyUsageOID, NameOID
from flask import Flask

from core.contracts import AuthorizationRequest
from core.csrf import SessionCSRF
from core.host_lifecycle_gateway import (
    CoreApprovedHostOperation, CoreHostLifecycleLeaseAuthority,
    create_host_lifecycle_core_control_app, create_host_lifecycle_core_control_server,
    register_host_lifecycle_route,
)
from core.local_auth import LocalAuthStore, _LocalAuthorization, _LocalIdentity
from deploy.host_lifecycle.service import (
    Ed25519LeaseVerifier, LifecycleError, SQLiteOperationLedger,
)
from deploy.host_lifecycle.transport import (
    AuditOutboxDispatcher, CoreAuditOutboxClient, CoreLeaseRevalidationClient,
    DevOpsGatewayHostLifecycleBroker, HostLifecycleMcpClient,
    create_devops_gateway_app, create_devops_gateway_mtls_server,
    create_host_lifecycle_app, create_host_lifecycle_mtls_server,
)
from deploy.host_lifecycle.mcp_adapter import (
    MCP_030_BUNDLE_SHA256, MCP_030_BUNDLE_SOURCE, MCP_030_RELEASE,
    MCP_030_WHEEL_SHA256, MCP_030_WHEEL_SOURCE,
    MCP_M2_PREDECESSOR, MCP_M2_SOURCE, MCP_M2_WHEEL_SHA256,
    MCP_M2_LOCK_SHA256, MCP_M2_UNIT_SHA256, MCP_M2_SOURCE_MEMBERS,
    MCP_M2_CONSOLE_SCRIPTS,
    create_mcp_030_host_lifecycle_service,
)


class _PinnedMcpRuntime:
    _HOST_LIFECYCLE_LOCK_TOKEN = object()
    APPROVED_MCP_RELEASES = {MCP_030_RELEASE: {
        "bundle_sha256": MCP_030_BUNDLE_SHA256, "source_commit": MCP_030_BUNDLE_SOURCE,
        "mcp_wheel_sha256": MCP_030_WHEEL_SHA256,
        "mcp_wheel_source_commit": MCP_030_WHEEL_SOURCE,
    }}
    LEGACY_MCP_PREDECESSORS = {MCP_M2_PREDECESSOR: {
        "source_commit": MCP_M2_SOURCE, "wheel_sha256": MCP_M2_WHEEL_SHA256,
        "requirements_lock_sha256": MCP_M2_LOCK_SHA256,
        "service_unit_sha256": MCP_M2_UNIT_SHA256,
        "source_members": MCP_M2_SOURCE_MEMBERS,
        "console_scripts": MCP_M2_CONSOLE_SCRIPTS,
    }}

    def __init__(self):
        self.calls = 0

    def verify_installed(self, *, _lock_token):
        self.calls += 1
        return {"release": MCP_030_RELEASE, "archive_hash_attested": False}


class _TestLock:
    @contextmanager
    def exclusive(self):
        yield


class HostLifecycleMtlsE2ETests(unittest.TestCase):
    def setUp(self):
        self.temp = tempfile.TemporaryDirectory()
        self.addCleanup(self.temp.cleanup)
        self.root = Path(self.temp.name)
        self.ca_path, self.identities = self._make_certificates()
        self.threads = []
        self.servers = []
        self.addCleanup(self._stop_servers)

    def _make_certificates(self):
        now = datetime.now(timezone.utc)
        ca_key = Ed25519PrivateKey.generate()
        ca_name = x509.Name([x509.NameAttribute(NameOID.COMMON_NAME, "synthetic lifecycle test CA")])
        ca = (x509.CertificateBuilder().subject_name(ca_name).issuer_name(ca_name)
              .public_key(ca_key.public_key()).serial_number(x509.random_serial_number())
              .not_valid_before(now - timedelta(minutes=1))
              .not_valid_after(now + timedelta(days=1))
              .add_extension(x509.BasicConstraints(ca=True, path_length=0), critical=True)
              .sign(ca_key, algorithm=None))
        ca_path = self.root / "ca.pem"
        ca_path.write_bytes(ca.public_bytes(serialization.Encoding.PEM))
        identities = {}
        for name in ("core", "gateway", "host"):
            key = Ed25519PrivateKey.generate()
            subject = x509.Name([x509.NameAttribute(NameOID.COMMON_NAME, name)])
            cert = (x509.CertificateBuilder().subject_name(subject).issuer_name(ca_name)
                    .public_key(key.public_key()).serial_number(x509.random_serial_number())
                    .not_valid_before(now - timedelta(minutes=1))
                    .not_valid_after(now + timedelta(days=1))
                    .add_extension(x509.SubjectAlternativeName([
                        x509.DNSName("localhost"), x509.IPAddress(ipaddress.ip_address("127.0.0.1"))]),
                        critical=False)
                    .add_extension(x509.ExtendedKeyUsage([
                        ExtendedKeyUsageOID.SERVER_AUTH, ExtendedKeyUsageOID.CLIENT_AUTH]),
                        critical=False).sign(ca_key, algorithm=None))
            cert_path, key_path = self.root / f"{name}.pem", self.root / f"{name}.key"
            cert_path.write_bytes(cert.public_bytes(serialization.Encoding.PEM))
            key_path.write_bytes(key.private_bytes(
                serialization.Encoding.PEM, serialization.PrivateFormat.PKCS8,
                serialization.NoEncryption()))
            identities[name] = {
                "cert": str(cert_path), "key": str(key_path),
                "fingerprint": cert.fingerprint(hashes.SHA256()).hex(),
            }
        return str(ca_path), identities

    @staticmethod
    def _port():
        with socket.socket() as sock:
            sock.bind(("127.0.0.1", 0))
            return sock.getsockname()[1]

    def _start(self, server):
        self.servers.append(server)
        thread = threading.Thread(target=server.serve_forever, daemon=True)
        thread.start()
        self.threads.append(thread)
        return server.server_port

    def _stop_servers(self):
        for server in reversed(self.servers):
            server.shutdown()
            server.server_close()
        for thread in self.threads:
            thread.join(timeout=2)

    def _mtls_args(self, identity):
        return {"ca_file": self.ca_path, "certificate": self.identities[identity]["cert"],
                "private_key": self.identities[identity]["key"]}

    def test_control_listeners_reject_wildcard_public_bind(self):
        from core.host_lifecycle_gateway import create_host_lifecycle_core_control_server
        from deploy.host_lifecycle.transport import create_devops_gateway_mtls_server

        with self.assertRaisesRegex(LifecycleError, "gateway_listener_bind_invalid"):
            create_devops_gateway_mtls_server(Flask("bad-gateway-bind"),
                host="0.0.0.0", port=18081,
                certificate=self.identities["gateway"]["cert"],
                private_key=self.identities["gateway"]["key"], client_ca=self.ca_path)
        with self.assertRaisesRegex(LifecycleError, "host_listener_bind_invalid"):
            create_host_lifecycle_mtls_server(Flask("bad-host-bind"),
                host="::", port=18082,
                certificate=self.identities["host"]["cert"],
                private_key=self.identities["host"]["key"], client_ca=self.ca_path,
                client_certificate_fingerprints=(self.identities["gateway"]["fingerprint"],))
        with self.assertRaisesRegex(LifecycleError, "core_host_lifecycle_listener_invalid"):
            create_host_lifecycle_core_control_server({
                "bind": "0.0.0.0", "port": 18083, "api": Flask("bad-core-bind"),
                "certificate": self.identities["core"]["cert"],
                "private_key": self.identities["core"]["key"],
                "client_ca": self.ca_path,
                "peer_fingerprints": (self.identities["gateway"]["fingerprint"],),
            })

    def test_core_authorization_crosses_gateway_and_host_then_audit_is_delivered(self):
        database = self.root / "standalone.sqlite3"
        store = LocalAuthStore(database)
        store.initialize_schema()
        principal_id = store.bootstrap_admin("operator@example.test", "Synthetic-Test-Password-27")
        identity_service = _LocalIdentity(store)
        authorization = _LocalAuthorization(identity_service)
        signing_key = Ed25519PrivateKey.generate()
        release_id, artifact_sha = MCP_030_RELEASE, MCP_030_BUNDLE_SHA256
        approved = CoreApprovedHostOperation(
            host_id="lab-host", component_id="mission-control-mcp", action="verify",
            release_id=release_id, artifact_sha256=artifact_sha,
            permission="admin:host-lifecycle:verify", policy_revision=9)
        authority = CoreHostLifecycleLeaseAuthority(
            database_path=database, authorization=authorization, signing_key=signing_key,
            key_id="core-test-1", gateway_id="devops-gateway-test",
            approved_operations=(approved,), audit_sink=store)
        public = signing_key.public_key().public_bytes(
            serialization.Encoding.Raw, serialization.PublicFormat.Raw)
        verifier = Ed25519LeaseVerifier({"core-test-1": public})

        control_api = create_host_lifecycle_core_control_app(authority, {
            self.identities["gateway"]["fingerprint"]: ("gateway", "devops-gateway-test"),
            self.identities["host"]["fingerprint"]: ("host", "lab-host"),
        })
        control_server = create_host_lifecycle_core_control_server({
            "bind": "127.0.0.1", "port": self._port(), "api": control_api,
            "certificate": self.identities["core"]["cert"],
            "private_key": self.identities["core"]["key"], "client_ca": self.ca_path,
            "peer_fingerprints": tuple(x["fingerprint"] for x in self.identities.values()),
        })
        control_port = self._start(control_server)
        control_endpoint = f"https://localhost:{control_port}"

        runtime = _PinnedMcpRuntime()
        ledger = SQLiteOperationLedger(self.root / "host-ledger.sqlite3", require_root_owner=False)
        host_revalidator = CoreLeaseRevalidationClient(
            endpoint=control_endpoint, **self._mtls_args("host"))
        host_service = create_mcp_030_host_lifecycle_service(
            runtime=runtime, host_id="lab-host", gateway_id="devops-gateway-test",
            lease_verifier=verifier, ledger=ledger, deployment_lock=_TestLock(),
            authorization_revalidator=host_revalidator)
        host_audit = AuditOutboxDispatcher(
            ledger, CoreAuditOutboxClient(endpoint=control_endpoint, **self._mtls_args("host")))
        host_api = create_host_lifecycle_app(host_service,
            peer_certificate_gateway_ids={self.identities["gateway"]["fingerprint"]:
                                          "devops-gateway-test"},
            audit_dispatcher=host_audit)
        host_server = create_host_lifecycle_mtls_server(
            host_api, host="127.0.0.1", port=self._port(),
            certificate=self.identities["host"]["cert"],
            private_key=self.identities["host"]["key"], client_ca=self.ca_path,
            client_certificate_fingerprints=(self.identities["gateway"]["fingerprint"],))
        host_port = self._start(host_server)

        gateway_core_revalidator = CoreLeaseRevalidationClient(
            endpoint=control_endpoint, **self._mtls_args("gateway"))
        host_client = HostLifecycleMcpClient(
            endpoint=f"https://localhost:{host_port}", **self._mtls_args("gateway"))
        broker = DevOpsGatewayHostLifecycleBroker(
            gateway_id="devops-gateway-test", lease_verifier=verifier,
            authorization_revalidator=gateway_core_revalidator,
            host_clients={"lab-host": host_client}, core_peer_id="core-service")
        gateway_api = create_devops_gateway_app(broker,
            core_certificate_fingerprints=(self.identities["core"]["fingerprint"],))
        gateway_server = create_devops_gateway_mtls_server(
            gateway_api, host="127.0.0.1", port=self._port(),
            certificate=self.identities["gateway"]["cert"],
            private_key=self.identities["gateway"]["key"], client_ca=self.ca_path)
        gateway_port = self._start(gateway_server)

        from deploy.host_lifecycle.transport import DevOpsGatewayHostLifecycleClient
        core_dispatcher = DevOpsGatewayHostLifecycleClient(
            endpoint=f"https://localhost:{gateway_port}", **self._mtls_args("core"))
        core_app = Flask("synthetic-core-route")
        core_app.secret_key = "synthetic-session-signing-key-only"
        csrf = SessionCSRF()
        register_host_lifecycle_route(core_app, authority=authority,
            identity_service=identity_service, csrf=csrf, dispatcher_client=core_dispatcher)

        raw_intent = {
            "component_id": "mission-control-mcp", "host_id": "lab-host",
            "action": "verify", "release_id": release_id,
            "artifact_sha256": artifact_sha, "idempotency_key": "synthetic-verify-00001",
            "request_id": "1" * 32, "desired_generation": 1,
        }
        token = "synthetic-csrf-token-value-32-bytes"
        client = core_app.test_client()
        with client.session_transaction() as core_session:
            core_session["standalone_admin_id"] = principal_id
            core_session["standalone_session_version"] = 1
            core_session["_core_csrf_token"] = token
        response = client.post("/dashboard/admin/host-lifecycle/execute",
            json={"intent": raw_intent, "confirmed": False},
            headers={"X-CSRF-Token": token})
        self.assertEqual(response.status_code, 200, response.get_json())
        result = response.get_json()
        self.assertEqual(result["status"], "succeeded")
        self.assertEqual(result["result"]["archive_hash_attested"], False)
        self.assertEqual(result["audit_delivery"], "delivered")
        self.assertEqual(runtime.calls, 1)

        db = store._connect()
        try:
            audit_events = db.execute(
                "SELECT event,result,correlation_id FROM standalone_auth_audit "
                "WHERE event LIKE 'host_lifecycle.%' ORDER BY audit_id").fetchall()
            deliveries = db.execute(
                "SELECT event_id,payload_sha256 FROM host_lifecycle_audit_delivery").fetchall()
        finally:
            db.close()
        self.assertEqual([row["event"] for row in audit_events], [
            "host_lifecycle.authorization", "host_lifecycle.operation_accepted",
            "host_lifecycle.operation_succeeded"])
        self.assertEqual(len(deliveries), 2)
        self.assertTrue(all(row["correlation_id"] for row in audit_events[1:]))
        self.assertEqual(runtime.calls, 1)

        # Replay the same Core audit delivery over mTLS. Core dedupes the event
        # and verifies that the payload did not change; the Audit Center row is
        # not duplicated.
        host_db = sqlite3.connect(self.root / "host-ledger.sqlite3")
        try:
            replay_rows = host_db.execute(
                "SELECT event_id,payload_json FROM audit_outbox ORDER BY sequence").fetchall()
        finally:
            host_db.close()
        sender = CoreAuditOutboxClient(endpoint=control_endpoint, **self._mtls_args("host"))
        for event_id, payload_json in replay_rows:
            self.assertTrue(sender.send(event_id, json.loads(payload_json)))
        altered_payload = json.loads(replay_rows[0][1])
        altered_payload["reason_code"] = "synthetic_rewrite"
        self.assertFalse(sender.send(replay_rows[0][0], altered_payload))
        db = store._connect()
        try:
            event_count = db.execute(
                "SELECT COUNT(*) FROM standalone_auth_audit WHERE event LIKE 'host_lifecycle.%'").fetchone()[0]
        finally:
            db.close()
        self.assertEqual(event_count, 3)
        from core.audit_center import _category, _event_source
        self.assertEqual(_event_source("host_lifecycle.operation_succeeded", set()), ("Core", "core"))
        self.assertEqual(_category("host_lifecycle.operation_succeeded"), "operations")

        # Core refuses a release/digest outside its host-owned allowlist before
        # minting a lease, even with a valid Superadmin session and CSRF token.
        changed_intent = dict(raw_intent, release_id="mcp-unapproved",
                              artifact_sha256="d" * 64, request_id="2" * 32,
                              idempotency_key="synthetic-denied-00001")
        denied = client.post("/dashboard/admin/host-lifecycle/execute",
            json={"intent": changed_intent, "confirmed": False},
            headers={"X-CSRF-Token": token})
        self.assertEqual(denied.status_code, 403)
        self.assertEqual(denied.get_json(), {"error": "core_host_lifecycle_operation_not_approved"})
        self.assertEqual(runtime.calls, 1)

        # A revoked session version cannot issue another authorization lease.
        self.assertTrue(store.revoke_admin_sessions(principal_id, expected_session_version=1))
        stale = client.post("/dashboard/admin/host-lifecycle/execute",
            json={"intent": dict(raw_intent, request_id="3" * 32,
                                  idempotency_key="synthetic-stale-00001"),
                  "confirmed": False}, headers={"X-CSRF-Token": token})
        self.assertEqual(stale.status_code, 403)
        self.assertEqual(runtime.calls, 1)

        # A caller without a client certificate cannot reach the dedicated Gateway.
        no_client_cert = ssl.create_default_context(cafile=self.ca_path)
        opener = build_opener(HTTPSHandler(context=no_client_cert))
        with self.assertRaises((URLError, OSError, http.client.HTTPException, ssl.SSLError)):
            opener.open(f"https://localhost:{gateway_port}/devops-gateway/v1/host-lifecycle/execute",
                        timeout=2)


if __name__ == "__main__":
    unittest.main()
