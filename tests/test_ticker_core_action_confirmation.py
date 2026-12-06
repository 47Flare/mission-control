"""Opt-in vertical test against an Atlas Core source worktree.

Run with TICKER_ATLAS_CORE_ROOT pointing at the Core checkout and the Ticker
test venv containing the Core development dependencies. All stores are temporary.
"""
import base64
import json
import os
from hashlib import sha256
from pathlib import Path
import re
import sys
import tempfile
import unittest
from urllib.parse import parse_qs, urlsplit


CORE_ROOT = os.environ.get("TICKER_ATLAS_CORE_ROOT")


class CoreClientStore:
    def client_contexts(self, subject):
        if subject != "synthetic-client":
            return []
        return [{"account_id": "synthetic-account-a", "name": "Account A"},
                {"account_id": "synthetic-account-b", "name": "Account B"}]

    def client_identity(self, subject, version, account_id=None):
        return subject if subject == "synthetic-client" and version == 1 else None

    def validate_client_session_hash(self, subject, version, session_hash,
                                     *, max_age_seconds=None):
        return (subject == "synthetic-client" and version == 1
                and re.fullmatch(r"[0-9a-f]{64}", session_hash or "") is not None)

    def account_is_active(self, account_id):
        return account_id in {"synthetic-account-a", "synthetic-account-b"}

    def has_permission(self, subject, account_id, permission, resource_id=None):
        return (subject == "synthetic-client" and self.account_is_active(account_id)
                and permission in {"ticker:view", "ticker:create", "ticker:reply",
                                  "ticker:manage", "ticker:admin"})

    def permission_details_for_user(self, account_id, subject, capabilities):
        return [{"capability": cap,
                 "effective": self.has_permission(subject, account_id, cap)}
                for cap in capabilities]

    def resource_services_for_account(self, account_id):
        return []


class IdentityService:
    def __init__(self, identity_type):
        self.identity = identity_type("synthetic-client", None, "client", True)

    def current_identity(self):
        return self.identity


class Authorization:
    def __init__(self, decision_type):
        self.decision_type = decision_type

    def authorize(self, request):
        allowed = request.permission in {
            "ticker:view", "ticker:create", "ticker:reply", "ticker:manage", "ticker:admin"}
        if request.client is not None:
            allowed = allowed and request.client.access_account_id in {
                "synthetic-account-a", "synthetic-account-b"}
        return self.decision_type(allowed, "granted" if allowed else "permission_denied")


class TicketAuthorization:
    def authorize_ticket(self, actor, permission, owner_account_id=None):
        return (permission in {"ticker:view", "ticker:create", "ticker:reply",
                               "ticker:manage", "ticker:admin"}
                and (owner_account_id is None or owner_account_id == actor.account_id))

    def authorize_email_recipient(self, *_args, **_kwargs):
        return False


class Audit:
    def emit(self, *_args, **_kwargs):
        return None


class AdminStore:
    def get_active_admin(self, _subject):
        return None


class LocalAuthorization:
    def authorize_admin_subject(self, *_args, **_kwargs):
        return False


class AccountDirectory:
    def for_plugin(self, _plugin_id, permissions=()):
        class Directory:
            def list_active(self):
                return []
        return Directory()


class ResourceRegistry:
    def for_plugin(self, _plugin_id, manifest, **kwargs):
        class View:
            _readable_types = frozenset(kwargs.get("readable_types", ()))
            _permissions = frozenset(manifest.permissions)

            def discover(self, *_args, **_kwargs):
                return ()
        return View()


class Csrf:
    def token(self):
        return "synthetic-csrf-token"

    def validate_current_request(self):
        from flask import request
        return request.form.get("csrf") == self.token()


@unittest.skipUnless(CORE_ROOT, "set TICKER_ATLAS_CORE_ROOT to run Core vertical test")
class TickerCoreActionConfirmationTests(unittest.TestCase):
    def test_create_requires_dashboard_session_csrf_and_durable_confirmation(self):
        core_root = str(Path(CORE_ROOT).resolve())
        if core_root not in sys.path:
            sys.path.append(core_root)

        from core.app import create_core_app
        from core.contracts import (AssistantActionPolicy, AuthorizationDecision,
                                    CoreServices, Identity)
        from core.csrf import SessionCSRF
        from core.external_oauth import register_external_oauth
        from core.plugin_registry import manifest_from_mapping
        from core.plugins import PluginSource
        from ticker_gateway import TickerConfig
        from ticker_gateway.plugin import TickerPlugin
        from ticker_gateway.tickets import SQLiteTicketRepository, TicketService

        with tempfile.TemporaryDirectory() as temp_dir:
            root = Path(temp_dir)
            store = CoreClientStore()
            audit = Audit()
            identity = IdentityService(Identity)
            repository = SQLiteTicketRepository(root / "ticker.sqlite3")
            repository.initialize()
            service = TicketService(repository, TicketAuthorization())
            manifest_path = Path(__file__).parents[1] / "ticker_gateway" / "manifest.json"
            manifest = manifest_from_mapping(json.loads(manifest_path.read_text(encoding="utf-8")))
            source = PluginSource(
                manifest,
                lambda: TickerPlugin(config=TickerConfig(enabled=True), ticket_service=service),
                service_less_assistant_actions=(
                    "ticket.list", "ticket.get", "ticket.history", "ticket.thread",
                    "ticket.create", "ticket.reply"),
                assistant_action_confirmation_policies={
                    "ticket.list": AssistantActionPolicy("none", "a" * 64),
                    "ticket.get": AssistantActionPolicy("none", "c" * 64),
                    "ticket.history": AssistantActionPolicy("none", "d" * 64),
                    "ticket.thread": AssistantActionPolicy("none", "e" * 64),
                    "ticket.create": AssistantActionPolicy("sensitive", "b" * 64),
                    "ticket.reply": AssistantActionPolicy("sensitive", "f" * 64),
                })
            app = create_core_app(
                secret_key="synthetic-test-secret-key-0123456789",
                services=CoreServices(identity=identity,
                                      authorization=Authorization(AuthorizationDecision),
                                      audit=audit),
                sources=(source,), enabled_plugins=("ticker",), trusted_plugins=("ticker",),
                csrf_protector=SessionCSRF())
            manager = app.extensions["47flare.plugin_manager"]
            self.assertEqual(manager.states["ticker"], "enabled")
            self.assertEqual(set(manager.assistant_actions), {
                "ticker.ticket.list", "ticker.ticket.get", "ticker.ticket.history",
                "ticker.ticket.thread", "ticker.ticket.create", "ticker.ticket.reply"})

            register_external_oauth(
                app, root=root, issuer="https://core.test", rate_key=b"r" * 32,
                introspection_secret="i" * 40, identity_service=identity, sessions=object(),
                store=store, auth_store=AdminStore(), local_authorization=LocalAuthorization(),
                plugin_manager=manager, resource_registry=ResourceRegistry(),
                account_directory=AccountDirectory(), account_context=object(), audit=audit,
                csrf=Csrf(), action_store_key=b"w" * 32)
            client = app.test_client()
            with client.session_transaction() as browser_session:
                browser_session["standalone_client_version"] = 1
                browser_session["standalone_client_session_id"] = "synthetic-session-id"

            redirect_uri = "http://127.0.0.1/callback"
            def authorize_account(account_id, suffix):
                verifier = (suffix * 48)[:48]
                challenge = base64.urlsafe_b64encode(
                    sha256(verifier.encode("ascii")).digest()).decode("ascii").rstrip("=")
                registration = client.post("/oauth/register", json={
                    "client_name": "Synthetic Ticker QA " + account_id,
                    "redirect_uris": [redirect_uri],
                    "token_endpoint_auth_method": "none",
                    "grant_types": ["authorization_code", "refresh_token"],
                    "response_types": ["code"],
                })
                self.assertEqual(registration.status_code, 201)
                client_id = registration.json["client_id"]
                query = {
                    "response_type": "code", "client_id": client_id,
                    "redirect_uri": redirect_uri, "scope": "mcp:read mcp:write",
                    "state": "synthetic-state-" + account_id,
                    "code_challenge": challenge, "code_challenge_method": "S256",
                    "resource": "https://core.test/mcp",
                }
                consent_page = client.get("/oauth/authorize", query_string=query)
                self.assertEqual(consent_page.status_code, 200)
                consent_csrf = re.search(
                    rb'name=csrf value="([^\"]+)"', consent_page.data).group(1).decode()
                consent = client.post("/oauth/authorize", data=dict(
                    query, csrf=consent_csrf, decision="allow", account_id=[account_id]))
                self.assertEqual(consent.status_code, 302)
                code = parse_qs(urlsplit(consent.headers["Location"]).query)["code"][0]
                token = client.post("/oauth/token", data={
                    "grant_type": "authorization_code", "client_id": client_id,
                    "code": code, "redirect_uri": redirect_uri,
                    "code_verifier": verifier, "resource": "https://core.test/mcp",
                })
                self.assertEqual(token.status_code, 200, token.get_data(as_text=True))
                return {"Authorization": "Bearer " + token.json["access_token"]}

            headers_a = authorize_account("synthetic-account-a", "a")
            catalog = client.get("/oauth/mcp/v1/actions", headers=headers_a)
            self.assertEqual(catalog.status_code, 200, catalog.get_json())
            self.assertEqual([row["id"] for row in catalog.json["actions"]],
                             ["ticker.ticket.create", "ticker.ticket.get",
                              "ticker.ticket.history", "ticker.ticket.list",
                              "ticker.ticket.reply", "ticker.ticket.thread"])
            request = client.post("/oauth/mcp/v1/actions/ticker.ticket.create",
                headers=headers_a, json={
                    "parameters": {"title": "Synthetic confirmed ticket",
                                   "body": "Synthetic confirmation flow"},
                    "idempotency_key": "ticker_core_confirmation_0001",
                })
            self.assertEqual(request.status_code, 202, request.get_json())
            operation_id = request.json["operation_id"]
            page = client.get("/dashboard/assistant-actions/" + operation_id + "/confirm")
            self.assertEqual(page.status_code, 200)
            csrf = re.search(rb'name="csrf" value="([^"]+)"', page.data).group(1).decode()
            approved = client.post("/dashboard/assistant-actions/" + operation_id + "/confirm",
                                   data={"csrf": csrf})
            self.assertEqual(approved.status_code, 303)
            result = client.post("/oauth/mcp/v1/actions/execute-approved",
                                 headers=headers_a, json={"operation_id": operation_id})
            self.assertEqual(result.status_code, 200, result.get_json())
            self.assertEqual(result.json["status"], "completed")
            def list_titles(headers, key):
                response = client.post("/oauth/mcp/v1/actions/ticker.ticket.list",
                    headers=headers, json={"parameters": {"limit": 50},
                        "idempotency_key": key})
                self.assertEqual(response.status_code, 200, response.get_json())
                return [row["title"] for row in response.json["result"]["tickets"]]

            self.assertEqual(list_titles(headers_a, "ticker_list_account_a_001"),
                             ["Synthetic confirmed ticket"])
            ticket_number_a = repository.list_tickets(
                owner_account_id="synthetic-account-a")[0].number

            def read_action(action_id, parameters, key, headers=headers_a):
                response = client.post("/oauth/mcp/v1/actions/" + action_id,
                    headers=headers, json={"parameters": parameters,
                                            "idempotency_key": key})
                self.assertEqual(response.status_code, 200, response.get_json())
                return response.json["result"]

            self.assertEqual(read_action("ticker.ticket.get",
                {"ticket_number": ticket_number_a}, "ticker_get_account_a_001")["number"],
                ticket_number_a)
            self.assertEqual(len(read_action("ticker.ticket.history",
                {"limit": 50, "ticket_number": ticket_number_a},
                "ticker_history_account_a_001")["events"]), 1)
            self.assertEqual(len(read_action("ticker.ticket.thread",
                {"limit": 30, "ticket_number": ticket_number_a},
                "ticker_thread_account_a_001")["messages"]), 1)

            reply_request = client.post("/oauth/mcp/v1/actions/ticker.ticket.reply",
                headers=headers_a, json={"parameters": {
                    "ticket_number": ticket_number_a,
                    "body": "Synthetic public reply"},
                    "idempotency_key": "ticker_reply_account_a_0001"})
            self.assertEqual(reply_request.status_code, 202, reply_request.get_json())
            reply_operation = reply_request.json["operation_id"]
            reply_page = client.get(
                "/dashboard/assistant-actions/" + reply_operation + "/confirm")
            self.assertEqual(reply_page.status_code, 200)
            reply_csrf = re.search(rb'name="csrf" value="([^\"]+)"',
                                   reply_page.data).group(1).decode()
            confirmed_reply = client.post(
                "/dashboard/assistant-actions/" + reply_operation + "/confirm",
                data={"csrf": reply_csrf})
            self.assertEqual(confirmed_reply.status_code, 303)
            reply_result = client.post("/oauth/mcp/v1/actions/execute-approved",
                headers=headers_a, json={"operation_id": reply_operation})
            self.assertEqual(reply_result.status_code, 200, reply_result.get_json())
            self.assertEqual(reply_result.json["status"], "completed")
            thread_after_reply = read_action("ticker.ticket.thread", {
                "limit": 30, "ticket_number": ticket_number_a},
                "ticker_thread_account_a_002")
            self.assertEqual([row["body"] for row in thread_after_reply["messages"]],
                             ["Synthetic confirmation flow", "Synthetic public reply"])

            headers_b = authorize_account("synthetic-account-b", "b")
            request_b = client.post("/oauth/mcp/v1/actions/ticker.ticket.create",
                headers=headers_b, json={
                    "parameters": {"title": "Synthetic B ticket", "body": "Account B"},
                    "idempotency_key": "ticker_core_account_b_create_01",
                })
            self.assertEqual(request_b.status_code, 202, request_b.get_json())
            operation_b = request_b.json["operation_id"]
            page_b = client.get("/dashboard/assistant-actions/" + operation_b + "/confirm")
            self.assertEqual(page_b.status_code, 200)
            csrf_b = re.search(rb'name="csrf" value="([^"]+)"', page_b.data).group(1).decode()
            approved_b = client.post("/dashboard/assistant-actions/" + operation_b + "/confirm",
                                     data={"csrf": csrf_b})
            self.assertEqual(approved_b.status_code, 303)
            result_b = client.post("/oauth/mcp/v1/actions/execute-approved",
                headers=headers_b, json={"operation_id": operation_b})
            self.assertEqual(result_b.status_code, 200, result_b.get_json())
            self.assertEqual(result_b.json["status"], "completed")
            self.assertEqual(list_titles(headers_a, "ticker_list_account_a_002"),
                             ["Synthetic confirmed ticket"])
            self.assertEqual(list_titles(headers_b, "ticker_list_account_b_001"),
                             ["Synthetic B ticket"])
            ticket_number_b = repository.list_tickets(
                owner_account_id="synthetic-account-b")[0].number
            cross_account = client.post("/oauth/mcp/v1/actions/ticker.ticket.get",
                headers=headers_a, json={"parameters": {"ticket_number": ticket_number_b},
                    "idempotency_key": "ticker_cross_account_get_001"})
            self.assertNotEqual(cross_account.status_code, 200, cross_account.get_json())
            db = repository._connect()
            try:
                self.assertEqual(db.execute("SELECT COUNT(*) FROM ticker_tickets").fetchone()[0], 2)
            finally:
                db.close()

