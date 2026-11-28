from datetime import datetime, timedelta, timezone
from hashlib import sha256
from http.client import HTTPSConnection
import io
import ipaddress
import json
from pathlib import Path
import tempfile
import threading
import unittest
from unittest.mock import patch

from cryptography import x509
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import rsa
from cryptography.x509.oid import NameOID

from log_agent import LogAgent, build_server_tls_context, make_handler, validate_log_agent_config


def _make_certificate(ca_key, ca_cert, common_name, *, server=False):
    key = rsa.generate_private_key(public_exponent=65537, key_size=2048)
    subject = x509.Name([x509.NameAttribute(NameOID.COMMON_NAME, common_name)])
    now = datetime.now(timezone.utc)
    builder = (x509.CertificateBuilder().subject_name(subject).issuer_name(ca_cert.subject)
               .public_key(key.public_key()).serial_number(x509.random_serial_number())
               .not_valid_before(now - timedelta(minutes=1))
               .not_valid_after(now + timedelta(days=1)))
    if server:
        builder = builder.add_extension(x509.SubjectAlternativeName(
            [x509.IPAddress(ipaddress.ip_address("127.0.0.1"))]), critical=False)
    cert = builder.sign(ca_key, hashes.SHA256())
    return key, cert


def _write_key(path, key):
    path.write_bytes(key.private_bytes(serialization.Encoding.PEM,
        serialization.PrivateFormat.PKCS8, serialization.NoEncryption()))


class LogAgentMutualTlsTests(unittest.TestCase):
    def test_mtls_and_client_fingerprint_allowlist_protects_real_http_request(self):
        with tempfile.TemporaryDirectory(prefix="log-agent-mtls-") as temp:
            root = Path(temp)
            ca_key = rsa.generate_private_key(public_exponent=65537, key_size=2048)
            ca_name = x509.Name([x509.NameAttribute(NameOID.COMMON_NAME, "Synthetic Log Agent Test CA")])
            now = datetime.now(timezone.utc)
            ca_cert = (x509.CertificateBuilder().subject_name(ca_name).issuer_name(ca_name)
                       .public_key(ca_key.public_key()).serial_number(x509.random_serial_number())
                       .not_valid_before(now - timedelta(minutes=1))
                       .not_valid_after(now + timedelta(days=1))
                       .add_extension(x509.BasicConstraints(ca=True, path_length=None), critical=True)
                       .sign(ca_key, hashes.SHA256()))
            server_key, server_cert = _make_certificate(ca_key, ca_cert, "localhost", server=True)
            allowed_key, allowed_cert = _make_certificate(ca_key, ca_cert, "core-client")
            other_key, other_cert = _make_certificate(ca_key, ca_cert, "other-client")

            ca_path, server_path, server_key_path = root / "ca.pem", root / "server.pem", root / "server.key"
            allowed_cert_path, allowed_key_path = root / "allowed.pem", root / "allowed.key"
            other_cert_path, other_key_path = root / "other.pem", root / "other.key"
            ca_path.write_bytes(ca_cert.public_bytes(serialization.Encoding.PEM))
            server_path.write_bytes(server_cert.public_bytes(serialization.Encoding.PEM))
            allowed_cert_path.write_bytes(allowed_cert.public_bytes(serialization.Encoding.PEM))
            other_cert_path.write_bytes(other_cert.public_bytes(serialization.Encoding.PEM))
            _write_key(server_key_path, server_key)
            _write_key(allowed_key_path, allowed_key)
            _write_key(other_key_path, other_key)

            log_path = root / "site.log"
            log_path.write_text(json.dumps({"ts": now.isoformat(), "level": "error",
                                           "message": "synthetic mTLS read"}) + "\n", encoding="utf-8")
            fingerprint = sha256(allowed_cert.public_bytes(serialization.Encoding.DER)).hexdigest()
            config = validate_log_agent_config({
                "format": 1,
                "listener": {"host": "127.0.0.1", "port": 9444,
                    "certificate": str(server_path), "private_key": str(server_key_path),
                    "client_ca": str(ca_path)},
                "client_fingerprints": [fingerprint], "log_roots": {"sites": str(root)},
                "sources": [{"id": "test-access", "account_id": "account-a",
                    "resource_id": "hosting-a", "server_resource_id": "server-a",
                    "kind": "error", "server": "nginx", "root_id": "sites",
                    "relative_path": "site.log", "rotation_count": 0,
                    "compressed_rotations": False, "isolation": {"mode": "dedicated"},
                    "status": "active"}],
            })
            agent = LogAgent(lambda: config)
            from http.server import HTTPServer
            server = HTTPServer(("127.0.0.1", 0), make_handler(agent))
            server.socket = build_server_tls_context(config["listener"]).wrap_socket(
                server.socket, server_side=True)
            thread = threading.Thread(target=server.serve_forever, daemon=True)
            thread.start()
            open_log_patch = patch("log_agent._open_log", return_value=io.BytesIO(
                (json.dumps({"ts": now.isoformat(), "level": "error",
                             "message": "synthetic mTLS read"}) + "\n").encode("utf-8")))
            open_log_patch.start()
            try:
                request = {"account_id": "account-a", "resource_id": "hosting-a",
                    "server_resource_id": "server-a", "source_id": "test-access",
                    "cursor": None, "max_lines": 10, "max_bytes": 8192,
                    "max_history_days": 1}
                for client_cert, client_key, expected in (
                        (allowed_cert_path, allowed_key_path, 200),
                        (other_cert_path, other_key_path, 403)):
                    context = __import__("ssl").create_default_context(cafile=str(ca_path))
                    context.load_cert_chain(str(client_cert), str(client_key))
                    connection = HTTPSConnection("127.0.0.1", server.server_port,
                                                  context=context, timeout=3)
                    connection.request("POST", "/v1/logs/read", body=json.dumps(request),
                                       headers={"Content-Type": "application/json"})
                    response = connection.getresponse()
                    payload = json.loads(response.read())
                    self.assertEqual(response.status, expected)
                    if expected == 200:
                        self.assertEqual(payload["entries"][0]["message"], "synthetic mTLS read")
                    else:
                        self.assertEqual(payload, {"error": "client_identity_denied"})
                    connection.close()
            finally:
                open_log_patch.stop()
                server.shutdown()
                server.server_close()
                thread.join(timeout=3)
                agent.close()


if __name__ == "__main__":
    unittest.main()
