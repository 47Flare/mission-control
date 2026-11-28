from __future__ import annotations

import sys
import unittest
import json
import os
import stat
import tempfile
from pathlib import Path
from types import SimpleNamespace
from types import MappingProxyType


ROOT = Path(__file__).parents[1]
sys.path.insert(0, str(ROOT / "plugins"))

from log_viewer.security import filter_records, normalize_record, sanitize_message, valid_source_definition
from log_viewer.service import LogViewerService, LogViewerUnavailable
from log_viewer.core_routes import create_blueprint
from log_viewer.plugin import _request_context


class Resource:
    def __init__(self, resource_id, account_id):
        self.id = resource_id
        self.account_id = account_id
        self.name = resource_id


class Registry:
    def __init__(self):
        self.items = {
            "site-a": Resource("site-a", "account-a"),
            "site-b": Resource("site-b", "account-b"),
        }
        self.account = "account-a"
        self.context = SimpleNamespace(access_account_id=self.account)

    def select_account(self, account_id):
        self.account = account_id
        self.context = SimpleNamespace(access_account_id=account_id)

    def discover(self, resource_type, *, permission, context=None):
        return tuple(item for item in self.items.values() if item.account_id == self.account)

    def get(self, resource_id, *, permission, context=None):
        item = self.items.get(resource_id)
        return item if item and item.account_id == self.account else None


class Entitlements:
    def __init__(self):
        self.calls = []

    def limits_for_service(self, service_key, *, permission, context=None):
        self.calls.append((service_key, permission, context))
        return MappingProxyType({"history_days": MappingProxyType({"value": 7, "unit": "days"}),
                                 "max_lines": MappingProxyType({"value": 200, "unit": "rows"})})


class Sources:
    def sources_for_resource(self, resource):
        return [MappingProxyType({"id": "access", "kind": "access", "server": "nginx",
                                  "resource_id": resource.id, "label": "Nginx access"})]


class Agent:
    def __init__(self):
        self.calls = []
        self.pages = [
            {"entries": [{"timestamp": "2026-11-28T10:00:00Z", "severity": "error",
                          "status_code": 500, "message": "GET /login?token=abc123 from 10.1.2.3"}],
             "next_cursor": "rotation:inode2:16", "has_more": True},
            {"entries": [{"timestamp": "2026-11-28T10:01:00Z", "severity": "info",
                          "status_code": 200, "message": "GET /health"}],
             "next_cursor": None, "has_more": False},
        ]

    def read_page(self, **kwargs):
        self.calls.append(kwargs)
        return self.pages.pop(0)


class SessionIdentity:
    def __init__(self, role="client", account="account-a"):
        self.role = role
        self.authenticated = True
        self.account = account


class Audit:
    def __init__(self):
        self.events = []

    def emit(self, event, fields, *, context=None):
        allowed_metadata = {"resource_type", "operation", "feature", "count", "bytes"}
        allowed_results = {"success", "denied", "unavailable"}
        if (event != "log.read" or fields.get("category") != "operations"
                or fields.get("result") not in allowed_results
                or set(fields.get("metadata", {})) - allowed_metadata):
            raise ValueError("plugin audit contract rejected event")
        self.events.append((event, fields, context))


class FixtureFileReader:
    """Test-only bounded reader for explicitly configured synthetic files."""
    def __init__(self, path_for, *, timeout=False):
        self.path_for = path_for
        self.timeout = timeout
        self.calls = []

    def read_page(self, *, resource_id, source_id, cursor, max_lines, max_bytes,
                  max_history_days, account_context=None):
        if self.timeout:
            raise TimeoutError("fixture timeout")
        self.calls.append((resource_id, source_id, cursor, max_lines, max_bytes, max_history_days))
        path = self.path_for(resource_id, source_id)
        flags = os.O_RDONLY | getattr(os, "O_BINARY", 0) | getattr(os, "O_NOFOLLOW", 0)
        fd = os.open(path, flags)
        try:
            info = os.fstat(fd)
            if not stat.S_ISREG(info.st_mode):
                raise PermissionError("not_regular")
            inode = (info.st_dev, info.st_ino)
            offset = 0
            if cursor:
                dev, ino, pos = (int(part, 16) for part in cursor.split(":"))
                if (dev, ino) == inode:
                    offset = min(pos, info.st_size)
            os.lseek(fd, offset, os.SEEK_SET)
            chunk = os.read(fd, max(1, min(max_bytes, 256 * 1024)))
            rows = []
            consumed = 0
            for raw in chunk.splitlines(keepends=True):
                if not raw.endswith(b"\n"):
                    break
                if len(rows) >= max_lines:
                    break
                consumed += len(raw)
                try:
                    rows.append(json.loads(raw.rstrip(b"\r\n").decode("utf-8")))
                except (UnicodeDecodeError, json.JSONDecodeError):
                    continue
            if not rows and chunk and b"\n" not in chunk and len(chunk) >= max_bytes:
                raise ValueError("fixture_line_too_large")
            next_offset = offset + consumed
            return {"entries": rows,
                    "next_cursor": f"{inode[0]:x}:{inode[1]:x}:{next_offset:x}",
                    "has_more": next_offset < info.st_size}
        finally:
            os.close(fd)


class LogViewerSecurityTests(unittest.TestCase):
    def setUp(self):
        self.temp = tempfile.TemporaryDirectory()
        self.addCleanup(self.temp.cleanup)
        self.root = Path(self.temp.name)

    def test_sanitizes_secrets_url_parameters_and_client_ip(self):
        result = sanitize_message(
            "Authorization: Bearer abc.def cookie=xyz token=secret "
            "GET https://user:pass@example.test/login?email=a%40b.test&x=1 from 192.0.2.8")
        for value in ("abc.def", "xyz", "secret", "user:pass", "a%40b.test", "192.0.2.8"):
            self.assertNotIn(value, result)
        self.assertIn("[REDACTED]", result)

    def test_normalizes_allowlisted_fields_and_filters(self):
        source = {"kind": "error", "label": "Apache error"}
        entry = normalize_record({"timestamp": "2026-11-28T10:00:00Z", "severity": "ERROR",
                                  "status_code": 503, "message": "upstream failed token=abc",
                                  "raw": "private"}, source)
        self.assertEqual(set(entry), {"timestamp", "source", "severity", "status_code", "message"})
        self.assertEqual(len(filter_records([entry], severity="error", status_code="503",
                                            query="upstream")), 1)
        self.assertEqual(filter_records([entry], status_code="404"), [])
        self.assertEqual(len(filter_records(
            [entry], since="2026-11-28T09:59", until="2026-11-28T10:01")), 1)
        self.assertEqual(filter_records([entry], since="not-a-date"), [])
        self.assertEqual(filter_records([entry], since="2026-11-28T11:00", until="2026-11-28T10:00"), [])

    def test_rejects_browser_supplied_paths_and_unapproved_server_or_kind(self):
        good = {"id": "x", "kind": "access", "server": "apache", "resource_id": "site-a"}
        self.assertTrue(valid_source_definition(good))
        self.assertFalse(valid_source_definition({**good, "path": "/var/log/auth.log"}))
        self.assertFalse(valid_source_definition({**good, "server": "custom-shell"}))
        self.assertFalse(valid_source_definition({**good, "kind": "database"}))
        self.assertTrue(valid_source_definition(MappingProxyType(good)))

    def test_reads_paginated_pages_and_applies_security_limits(self):
        agent = Agent()
        svc = LogViewerService(resource_registry=Registry(), entitlement_port=Entitlements(),
                               reader=agent, source_registry=Sources(), audit_port=Audit())
        identity = SimpleNamespace(role="client", authenticated=True)
        first = svc.read_site(identity=identity, resource_id="site-a", source_id="access", limit=900)
        second = svc.read_site(identity=identity, resource_id="site-a", source_id="access",
                               cursor=first["next_cursor"])
        self.assertEqual(len(first["entries"]), 1)
        self.assertEqual(agent.calls[0]["max_lines"], 200)
        self.assertEqual(agent.calls[0]["max_bytes"], 256 * 1024)
        self.assertEqual(agent.calls[0]["max_history_days"], 7)
        self.assertIsNone(agent.calls[0]["account_context"])
        self.assertEqual(agent.calls[1]["cursor"], "rotation:inode2:16")
        self.assertFalse(second["has_more"])
        self.assertNotIn("abc123", first["entries"][0]["message"])

    def test_mc_logs_02_audit_uses_allowlisted_metadata_and_live_context(self):
        account = SimpleNamespace(owner_account_id="account-a", access_account_id="account-a", delegated=False)
        audit = Audit()
        svc = LogViewerService(resource_registry=Registry(), entitlement_port=Entitlements(),
                               reader=Agent(), source_registry=Sources(), audit_port=audit)
        svc.read_site(identity=SimpleNamespace(role="client", authenticated=True),
                      resource_id="site-a", source_id="access", account_context=account)
        event, fields, emitted_context = audit.events[-1]
        self.assertEqual(event, "log.read")
        self.assertEqual(fields["metadata"]["resource_type"], "hosting")
        self.assertEqual(fields["metadata"]["operation"], "view")
        self.assertFalse(set(fields["metadata"]) - {"feature", "resource_type", "operation", "count", "bytes"})
        self.assertEqual(emitted_context, account)

    def test_cross_account_resource_never_reaches_agent(self):
        agent = Agent()
        registry = Registry()
        registry.account = "account-a"
        svc = LogViewerService(resource_registry=registry, entitlement_port=Entitlements(),
                               reader=agent, source_registry=Sources(), audit_port=Audit())
        with self.assertRaises(PermissionError):
            svc.read_site(identity=SimpleNamespace(role="client", authenticated=True), resource_id="site-b",
                          source_id="access")
        self.assertEqual(agent.calls, [])

    def test_account_a_and_b_reads_are_isolated_in_both_directions(self):
        registry = Registry()
        agent = Agent()
        svc = LogViewerService(resource_registry=registry, entitlement_port=Entitlements(),
                               reader=agent, source_registry=Sources(), audit_port=Audit())
        svc.read_site(identity=SessionIdentity(account="account-a"),
                      resource_id="site-a", source_id="access")
        registry.select_account("account-b")
        svc.read_site(identity=SessionIdentity(account="account-b"),
                      resource_id="site-b", source_id="access")
        registry.select_account("account-a")
        with self.assertRaises(PermissionError):
            svc.read_site(identity=SessionIdentity(account="account-a"),
                          resource_id="site-b", source_id="access")
        self.assertEqual([(call["resource_id"], call["account_context"])
                          for call in agent.calls], [("site-a", None), ("site-b", None)])

    def test_missing_audit_fails_closed_before_returning_logs(self):
        svc = LogViewerService(resource_registry=Registry(), entitlement_port=Entitlements(),
                               reader=Agent(), source_registry=Sources(), audit_port=None)
        with self.assertRaises(LogViewerUnavailable):
            svc.read_site(identity=SimpleNamespace(role="client", authenticated=True), resource_id="site-a",
                          source_id="access")

    def test_superadmin_requires_selected_host_context(self):
        svc = LogViewerService(resource_registry=Registry(), entitlement_port=Entitlements(),
                               reader=Agent(), source_registry=Sources(), audit_port=Audit())
        with self.assertRaises(PermissionError):
            svc.read_site(identity=SimpleNamespace(role="superadmin", authenticated=True), resource_id="site-a",
                          source_id="access", account_context=None)

    def test_superadmin_context_is_forwarded_to_host_reader(self):
        account = SimpleNamespace(owner_account_id="account-a", access_account_id="account-a", delegated=False)
        agent = Agent()
        svc = LogViewerService(resource_registry=Registry(), entitlement_port=Entitlements(),
                               reader=agent, source_registry=Sources(), audit_port=Audit())
        svc.read_site(identity=SessionIdentity(role="superadmin"),
                      resource_id="site-a", source_id="access", account_context=account)
        self.assertIs(agent.calls[0]["account_context"], account)

    def test_fixture_reader_paginates_incrementally_and_detects_rotation(self):
        path = self.root / "access.log"
        def write(message, stamp):
            with path.open("a", encoding="utf-8") as stream:
                stream.write(json.dumps({"timestamp": stamp, "severity": "info", "message": message}) + "\n")
        write("one", "2026-11-28T10:00:00Z")
        write("two", "2026-11-28T10:01:00Z")
        reader = FixtureFileReader(lambda _resource, _source: path)
        first = reader.read_page(resource_id="site-a", source_id="access", cursor=None,
                                 max_lines=1, max_bytes=4096, max_history_days=7)
        second = reader.read_page(resource_id="site-a", source_id="access", cursor=first["next_cursor"],
                                  max_lines=1, max_bytes=4096, max_history_days=7)
        self.assertEqual([item["message"] for item in first["entries"]], ["one"])
        self.assertTrue(first["has_more"])
        self.assertEqual([item["message"] for item in second["entries"]], ["two"])
        rotated = self.root / "access.log.1"
        path.replace(rotated)
        write("after rotation", "2026-11-28T10:02:00Z")
        latest = reader.read_page(resource_id="site-a", source_id="access", cursor=second["next_cursor"],
                                  max_lines=1, max_bytes=4096, max_history_days=7)
        self.assertEqual([item["message"] for item in latest["entries"]], ["after rotation"])

    def test_entitlement_without_history_limit_fails_closed(self):
        class NoHistory(Entitlements):
            def limits_for_service(self, service_key, *, permission, context=None):
                return {"max_lines": {"value": 5, "unit": "rows"}}
        reader = Agent()
        svc = LogViewerService(resource_registry=Registry(), entitlement_port=NoHistory(),
                               reader=reader, source_registry=Sources(), audit_port=Audit())
        with self.assertRaises(PermissionError):
            svc.read_site(identity=SimpleNamespace(role="client", authenticated=True),
                          resource_id="site-a", source_id="access")
        self.assertEqual(reader.calls, [])

    def test_reader_response_over_limit_is_withheld(self):
        class OversizedReader:
            def read_page(self, **_kwargs):
                return {"entries": [{"message": "synthetic"}] * 201,
                        "next_cursor": None, "has_more": True}
        audit = Audit()
        svc = LogViewerService(resource_registry=Registry(), entitlement_port=Entitlements(),
                               reader=OversizedReader(), source_registry=Sources(), audit_port=audit)
        with self.assertRaises(LogViewerUnavailable):
            svc.read_site(identity=SimpleNamespace(role="client", authenticated=True),
                          resource_id="site-a", source_id="access", limit=200)
        self.assertEqual(audit.events[-1][0], "log.read")
        self.assertEqual(audit.events[-1][1]["result"], "unavailable")

    def test_reader_rejects_unauthorized_source_before_io_and_audits_denial(self):
        reader = Agent()
        audit = Audit()
        svc = LogViewerService(resource_registry=Registry(), entitlement_port=Entitlements(),
                               reader=reader, source_registry=Sources(), audit_port=audit)
        with self.assertRaises(PermissionError):
            svc.read_site(identity=SimpleNamespace(role="client", authenticated=True),
                          resource_id="site-a", source_id="/etc/passwd")
        self.assertEqual(reader.calls, [])
        event, fields, context = audit.events[0]
        self.assertEqual(event, "log.read")
        self.assertEqual(fields["result"], "denied")

    def test_unavailable_file_and_timeout_fail_closed_and_emit_official_audit(self):
        missing = self.root / "missing.log"
        reader = FixtureFileReader(lambda _resource, _source: missing)
        audit = Audit()
        svc = LogViewerService(resource_registry=Registry(), entitlement_port=Entitlements(),
                               reader=reader, source_registry=Sources(), audit_port=audit)
        identity = SimpleNamespace(role="client", authenticated=True)
        with self.assertRaises(LogViewerUnavailable):
            svc.read_site(identity=identity, resource_id="site-a", source_id="access")
        self.assertEqual(audit.events[-1][0], "log.read")
        self.assertEqual(audit.events[-1][1]["result"], "unavailable")
        event_count = len(audit.events)

        timed = FixtureFileReader(lambda _resource, _source: missing, timeout=True)
        svc = LogViewerService(resource_registry=Registry(), entitlement_port=Entitlements(),
                               reader=timed, source_registry=Sources(), audit_port=audit)
        with self.assertRaises(LogViewerUnavailable):
            svc.read_site(identity=identity, resource_id="site-a", source_id="access")
        self.assertEqual(len(audit.events), event_count + 1)
        self.assertEqual(audit.events[-1][1]["result"], "unavailable")

    def test_audit_failure_withholds_page_without_misreporting_agent_failure(self):
        class BrokenAudit(Audit):
            def emit(self, *_args, **_kwargs):
                raise OSError("synthetic sink failure")
        svc = LogViewerService(resource_registry=Registry(), entitlement_port=Entitlements(),
                               reader=Agent(), source_registry=Sources(), audit_port=BrokenAudit())
        with self.assertRaises(LogViewerUnavailable) as raised:
            svc.read_site(identity=SimpleNamespace(role="client", authenticated=True),
                          resource_id="site-a", source_id="access")
        self.assertEqual(str(raised.exception), "audit_unavailable")


class LogViewerRouteTests(unittest.TestCase):
    def _app(self, service, *, identity=None, context=None):
        from flask import Flask
        app = Flask(__name__, template_folder=str(ROOT / "templates"))
        app.register_blueprint(create_blueprint(
            service, identity_provider=lambda: identity,
            context_provider=lambda: context,
            accounts_provider=lambda: ({"id": "account-a", "name": "A"},)
                if identity and identity.role == "superadmin" else (),
        ), url_prefix="/dashboard/log-viewer")
        return app.test_client()

    def test_html_pagination_preserves_filters_and_selected_account_context(self):
        account = SimpleNamespace(owner_account_id="account-a", access_account_id="account-a",
                                  delegated=False)

        class RouteService:
            calls = []
            def list_sites(self, **_kwargs):
                return (Resource("site-a", "account-a"),)
            def list_sources(self, **_kwargs):
                return ({"id": "access", "label": "Nginx access"},)
            def read_site(self, **kwargs):
                self.calls.append(kwargs)
                return {"entries": [], "next_cursor": "opaque-next", "has_more": True}

        service = RouteService()
        client = self._app(service, identity=SessionIdentity(role="superadmin"), context=account)
        query = ("?account=account-a&site=site-a&source=access&severity=error&status=500"
                 "&since=2026-11-28T10%3A00&until=2026-11-28T11%3A00&q=upstream&lang=en")
        response = client.get("/dashboard/log-viewer/" + query)
        self.assertEqual(response.status_code, 200)
        html = response.get_data(as_text=True)
        self.assertIn("Next events", html)
        self.assertIn("cursor=opaque-next", html)
        self.assertIn("account=account-a", html)
        self.assertIn("severity=error", html)
        self.assertIn("q=upstream", html)
        self.assertIs(service.calls[0]["account_context"], account)
        self.assertIsNone(service.calls[0]["cursor"])

        second = client.get("/dashboard/log-viewer/" + query + "&cursor=opaque-next")
        self.assertEqual(second.status_code, 200)
        self.assertEqual(service.calls[1]["cursor"], "opaque-next")
        self.assertIs(service.calls[1]["account_context"], account)

    def test_unavailable_source_is_not_rendered_as_empty_logs(self):
        class UnavailableService:
            def list_sites(self, **_kwargs):
                return (Resource("site-a", "account-a"),)
            def list_sources(self, **_kwargs):
                return ({"id": "access", "label": "Nginx access"},)
            def read_site(self, **_kwargs):
                raise LogViewerUnavailable("log_source_unavailable")

        client = self._app(UnavailableService(), identity=SessionIdentity())
        response = client.get("/dashboard/log-viewer/?site=site-a&source=access&lang=en")
        html = response.get_data(as_text=True)
        self.assertEqual(response.status_code, 200)
        self.assertIn("The log source is temporarily unavailable.", html)
        self.assertIn("The source is unavailable; events could not be retrieved.", html)
        self.assertIn("Unavailable", html)
        self.assertNotIn("No events matched these filters.", html)

    def test_superadmin_account_selector_is_resolved_only_after_core_allowlist(self):
        account = SimpleNamespace(owner_account_id="account-a", access_account_id="account-a",
                                  delegated=False)

        class Directory:
            def __init__(self):
                self.scope = None
            def for_plugin(self, plugin_id, permissions):
                self.scope = (plugin_id, permissions)
                return self
            def list_active(self):
                return ({"id": "account-a", "name": "A"},)

        directory = Directory()
        identity = SimpleNamespace(role="superadmin", authenticated=True)
        ports = {"core.account_directory": directory,
                 "core.account_context": lambda account_id: account if account_id == "account-a" else None}
        context = SimpleNamespace(services=SimpleNamespace(
            identity=SimpleNamespace(current_identity=lambda: identity), plugin_ports=ports))
        from flask import Flask
        app = Flask(__name__)
        with app.test_request_context("/?account=account-a"):
            self.assertIs(_request_context(context), account)
        with app.test_request_context("/?account=account-b"):
            self.assertIsNone(_request_context(context))
        self.assertEqual(directory.scope, ("log-viewer", ("log-viewer:view",)))


if __name__ == "__main__":
    unittest.main()
