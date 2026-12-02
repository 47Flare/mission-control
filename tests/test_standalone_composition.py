import sqlite3
import sys
import tempfile
import types
import unittest
import json
import os
from concurrent.futures import ThreadPoolExecutor
from pathlib import Path
from unittest.mock import patch

from flask import Blueprint, abort, session

from core.contracts import AuthorizationDecision, ClientContext, CoreServices, Identity
from core.csrf import SessionCSRF
from core.plugin_registry import manifest_from_mapping
from core.plugins import PluginSource
from core.plugin_state import SQLitePluginStateStore
from core.standalone import (StandaloneConfigurationError,
                             _ensure_assistant_action_store_key,
                             _load_assistant_action_store_key,
                             _customer_storage_port_is_approved,
                             _load_plugin_catalog,
                             _resource_authorization_policies_for_specs,
                             _validate_standalone_imports,
                             _standalone_client_context,
                             _sql_gateway_policy_is_ready,
                             create_standalone_app,
                             initialize_standalone_instance)
from core.plugin_sources import (PluginDistributionSpec, _additional_spec_source,
                                 _approved_assistant_action_ids)
from core.plugin_distributions import PluginDistributionError
from core.resource_authorization import (PluginResourceAuthorizationPolicy,
                                         ResourceOperationPolicy)


class _LocalAuthStore:
    def __init__(self, database_path, *, rate_limit_key=None,
                 authorization_coordinator=None):
        self.path = Path(database_path)
        self.authorization_coordinator = authorization_coordinator

    def initialize_schema(self):
        db = sqlite3.connect(self.path)
        try:
            db.execute("""CREATE TABLE IF NOT EXISTS standalone_admins (
                admin_id TEXT PRIMARY KEY, username TEXT, active INTEGER,
                created_at TEXT, updated_at TEXT)""")
            db.commit()
        finally:
            db.close()

    def bootstrap_admin(self, username, password):
        db = sqlite3.connect(self.path)
        try:
            db.execute("""INSERT INTO standalone_admins
                VALUES ('synthetic-admin','synthetic-admin',1,'2026-01-01','2026-01-01')""")
            db.commit()
        finally:
            db.close()

    def admin_exists(self):
        if not self.path.is_file():
            return False
        db = sqlite3.connect(self.path)
        try:
            return db.execute("SELECT 1 FROM standalone_admins LIMIT 1").fetchone() is not None
        finally:
            db.close()

    def verify_login(self, username, password, remote_addr=None):
        return self.admin_exists()


class _TestIdentity:
    def current_identity(self):
        if session.get("test_admin") is True:
            return Identity("synthetic-standalone-admin", None, "superadmin", True)
        return None


class _TestAuthorization:
    def authorize(self, request):
        return AuthorizationDecision(
            request.identity.authenticated is True and (
                request.permission == "core:authenticated"
                or (request.identity.role == "superadmin"
                    and request.permission == "admin:plugins")))


class _TestAudit:
    def emit(self, *_args, **_kwargs):
        return None


class _TestSessions:
    def establish(self, identity):
        session.clear()
        session["test_admin"] = True
        self.rotate_csrf()

    def rotate_csrf(self):
        return SessionCSRF().rotate()

    def renew(self):
        return session.get("test_admin") is True

    def expire(self):
        self.invalidate()

    def invalidate(self):
        session.clear()


def _fake_local_auth_module():
    module = types.ModuleType("core.local_auth")
    module.LocalAuthStore = _LocalAuthStore

    def create_local_auth_components(database_path, *, rate_limit_key, csrf=None,
                                     administration_store=None,
                                     authorization_coordinator=None):
        csrf = csrf or SessionCSRF()
        store = _LocalAuthStore(database_path, rate_limit_key=rate_limit_key,
                                authorization_coordinator=authorization_coordinator)
        identity = _TestIdentity()
        services = CoreServices(
            identity=identity,
            authorization=_TestAuthorization(),
            audit=_TestAudit(),
            sessions=_TestSessions(),
        )
        blueprint = Blueprint("standalone_local_auth", __name__)

        @blueprint.get("/dashboard/login")
        def login_page():
            return "synthetic login form", 200

        @blueprint.post("/dashboard/login")
        def login_post():
            if not csrf.validate_current_request():
                abort(400)
            session["test_admin"] = True
            return "ok", 200

        @blueprint.post("/dashboard/logout")
        def logout_post():
            if not csrf.validate_current_request():
                abort(400)
            services.sessions.invalidate()
            return "", 204

        client_access = types.SimpleNamespace(current_context=lambda: None)
        return types.SimpleNamespace(
            services=services, login_blueprint=blueprint, csrf=csrf, store=store,
            client_access=client_access)

    module.create_local_auth_components = create_local_auth_components
    return module


class StandaloneCompositionTests(unittest.TestCase):
    def test_plugin_catalog_accepts_only_bounded_notification_audience_approval(self):
        initialize_standalone_instance(self.root)
        event = "synthetic.invoice.reminder"
        entry = {
            "name": "synthetic-ledger", "distribution_name": "47flare-synthetic-ledger",
            "entry_point_name": "synthetic-ledger",
            "entry_point_value": "synthetic_ledger:create_plugin",
            "module_name": "synthetic_ledger", "manifest_path": "synthetic_ledger/manifest.json",
            "port_keys": ["core.events"], "initialize_on_startup": True,
            "notification_event_approvals": {event: {
                "delivery_guard": "synthetic.invoice.eligibility",
                "admin_recipients": "active_superadmins",
                "resource_type": "financial-ledger"}},
        }
        (self.root / "plugins.json").write_text(
            json.dumps({"format": 1, "plugins": [entry]}), encoding="utf-8")
        spec = _load_plugin_catalog(self.root)[0]
        self.assertEqual(spec.notification_event_approvals[event]["admin_recipients"],
                         "active_superadmins")
        self.assertEqual(spec.notification_event_approvals[event]["resource_type"],
                         "financial-ledger")
        entry["notification_event_approvals"][event]["admin_recipients"] = "all_users"
        (self.root / "plugins.json").write_text(
            json.dumps({"format": 1, "plugins": [entry]}), encoding="utf-8")
        with self.assertRaises(StandaloneConfigurationError):
            _load_plugin_catalog(self.root)
    def test_multi_target_admin_authorization_uses_exact_account_and_resource_scopes(self):
        from types import SimpleNamespace
        from core.contracts import AuthorizationDecision
        from core.standalone import _standalone_assistant_action_admin_authorization_live

        calls = []
        class Authorization:
            @staticmethod
            def authorize_admin_subject(actor_id, version, request):
                calls.append((request.permission, request.resource_id,
                              request.resource_type, request.client.access_account_id))
                allowed = (request.permission, request.resource_type) in {
                    ("admin:accounts:view", "account"),
                    ("admin:resources:authorize", "account"),
                }
                return AuthorizationDecision(allowed, "synthetic")

        auth = SimpleNamespace(
            store=SimpleNamespace(get_active_admin=lambda actor: {
                "role": "superadmin", "session_version": 9}),
            services=SimpleNamespace(authorization=Authorization()))
        administration = SimpleNamespace(account_is_active=lambda account: True)
        policy = SimpleNamespace(resource_type="database")
        operation = SimpleNamespace()
        self.assertTrue(_standalone_assistant_action_admin_authorization_live(
            auth=auth, administration=administration, actor_id="admin-1",
            session_version=9, account_id="account-b", plugin_policy=policy,
            operation_policy=operation, resource_id="account-b",
            target_kind="account", target_resource_type="account"))
        self.assertEqual(calls, [
            ("admin:accounts:view", "account-b", "account", "account-b"),
            ("admin:resources:authorize", "account-b", "account", "account-b")])

        calls.clear()
        self.assertFalse(_standalone_assistant_action_admin_authorization_live(
            auth=auth, administration=administration, actor_id="admin-1",
            session_version=9, account_id="account-b", plugin_policy=policy,
            operation_policy=operation, resource_id="database-b",
            target_kind="resource", target_resource_type="database"))
        self.assertEqual(calls, [
            ("admin:resources:authorize", "database-b", "database", "account-b")])

    def test_plugin_catalog_loads_explicit_host_resource_authorization_policies(self):
        initialize_standalone_instance(self.root)
        catalog = {"format": 1, "plugins": [{
            "name": "synthetic-ledger",
            "distribution_name": "47flare-synthetic-ledger",
            "entry_point_name": "synthetic-ledger",
            "entry_point_value": "synthetic_ledger:create_plugin",
            "module_name": "synthetic_ledger",
            "manifest_path": "synthetic_ledger/manifest.json",
            "port_keys": ["core.resource_authorization", "core.platform_context"],
            "initialize_on_startup": True,
            "resource_read_types": ["financial-ledger"],
            "platform_contexts": {"synthetic-ledger.books": "acc_internal_synthetic"},
            "assistant_action_catalog_enabled": True,
            "assistant_action_approvals": {
                "synthetic-ledger.ledger.read": "1.2.3"},
            "resource_authorization_policies": [{
                "service_key": "synthetic-ledger.books",
                "resource_type": "financial-ledger",
                "operations": {"ledger.read": {
                    "permission": "ledger:read",
                    "required_permissions": ["ledger:read"],
                    "methods": ["GET"],
                    "max_ttl_seconds": 60,
                    "assistant_action_versions": {
                        "synthetic-ledger.ledger.read": "1.2.3"},
                    "assistant_action_target_slots": {
                        "synthetic-ledger.ledger.read": ["source", "destination"]},
                    "assistant_action_policy_revisions": {
                        "synthetic-ledger.ledger.read": "ledger-binding-v1"},
                    "assistant_action_target_bindings": {
                        "synthetic-ledger.ledger.read": {
                            "command_plugin_id": "synthetic-ledger",
                            "command_service_key": "synthetic-ledger.books",
                            "capability": "ledger:read", "oauth_scope": "mcp:read",
                            "target_provider_id": "synthetic-ledger",
                            "target_resource_type": "financial-ledger",
                            "target_service_key": "synthetic-ledger.books",
                            "relation_type": "ledger.account-association.v1",
                            "confirmation_class": "privileged",
                            "slots": ["source", "destination"]}},
                }},
            }],
        }]}
        (self.root / "plugins.json").write_text(json.dumps(catalog), encoding="utf-8")

        specs = _load_plugin_catalog(self.root)
        self.assertEqual(len(specs), 1)
        spec = specs[0]
        self.assertEqual(spec.resource_read_types, ("financial-ledger",))
        self.assertTrue(spec.assistant_action_catalog_enabled)
        self.assertEqual(dict(spec.assistant_action_approvals),
                         {"synthetic-ledger.ledger.read": "1.2.3"})
        self.assertEqual(dict(spec.platform_contexts),
                         {"synthetic-ledger.books": "acc_internal_synthetic"})
        policy = spec.resource_authorization_policies[0]
        self.assertEqual((policy.plugin_id, policy.service_key, policy.resource_type),
                         ("synthetic-ledger", "synthetic-ledger.books", "financial-ledger"))
        self.assertEqual(policy.operations["ledger.read"].permission, "ledger:read")
        self.assertEqual(dict(policy.operations["ledger.read"].assistant_action_versions),
                         {"synthetic-ledger.ledger.read": "1.2.3"})
        self.assertEqual(dict(policy.operations["ledger.read"].assistant_action_target_slots),
                         {"synthetic-ledger.ledger.read": ("source", "destination")})
        self.assertEqual(dict(policy.operations["ledger.read"].assistant_action_policy_revisions),
                         {"synthetic-ledger.ledger.read": "ledger-binding-v1"})
        target_policy = policy.operations[
            "ledger.read"].assistant_action_target_bindings["synthetic-ledger.ledger.read"]
        self.assertEqual((target_policy.command_plugin_id,
                          target_policy.target_provider_id,
                          target_policy.target_resource_type,
                          target_policy.target_service_key),
                         ("synthetic-ledger", "synthetic-ledger", "financial-ledger",
                          "synthetic-ledger.books"))
        configured = _resource_authorization_policies_for_specs(specs)
        self.assertEqual(configured["synthetic-ledger"], spec.resource_authorization_policies)
        self.assertIn("sql-manager", configured)

        catalog["plugins"][0]["resource_authorization_policies"][0]["operations"][
            "ledger.read"]["assistant_action_versions"] = {
                "other-plugin.ledger.read": "1.2.3"}
        (self.root / "plugins.json").write_text(json.dumps(catalog), encoding="utf-8")
        with self.assertRaises(StandaloneConfigurationError):
            _load_plugin_catalog(self.root)

    def test_assistant_action_catalog_config_is_strict_and_version_bound(self):
        initialize_standalone_instance(self.root)
        entry = {
            "name": "synthetic-ledger",
            "distribution_name": "47flare-synthetic-ledger",
            "entry_point_name": "synthetic-ledger",
            "entry_point_value": "synthetic_ledger:create_plugin",
            "module_name": "synthetic_ledger",
            "manifest_path": "synthetic_ledger/manifest.json",
            "port_keys": [], "initialize_on_startup": True,
        }
        (self.root / "plugins.json").write_text(json.dumps({
            "format": 1, "plugins": [entry]}), encoding="utf-8")
        default_spec = _load_plugin_catalog(self.root)[0]
        self.assertFalse(default_spec.assistant_action_catalog_enabled)
        self.assertEqual(dict(default_spec.assistant_action_approvals), {})

        entry["assistant_action_catalog_enabled"] = True
        entry["assistant_action_approvals"] = {
            "synthetic-ledger.ledger.read": "1.2.3"}
        (self.root / "plugins.json").write_text(json.dumps({
            "format": 1, "plugins": [entry]}), encoding="utf-8")
        spec = _load_plugin_catalog(self.root)[0]
        manifest = types.SimpleNamespace(assistant_actions=(
            {"id": "ledger.read", "version": "1.2.3"},
            {"id": "ledger.write", "version": "1.0.0"},
        ))
        self.assertEqual(_approved_assistant_action_ids(spec, manifest), ("ledger.read",))
        self.assertEqual(_approved_assistant_action_ids(default_spec, manifest), ())

        entry["assistant_action_catalog_enabled"] = False
        (self.root / "plugins.json").write_text(json.dumps({
            "format": 1, "plugins": [entry]}), encoding="utf-8")
        disabled_spec = _load_plugin_catalog(self.root)[0]
        self.assertEqual(
            _approved_assistant_action_ids(disabled_spec, manifest), ())

        entry["assistant_action_approvals"] = {
            "synthetic-ledger.ledger.read": "1.2.4"}
        (self.root / "plugins.json").write_text(json.dumps({
            "format": 1, "plugins": [entry]}), encoding="utf-8")
        stale_spec = _load_plugin_catalog(self.root)[0]
        self.assertEqual(_approved_assistant_action_ids(stale_spec, manifest), ())

        for approval in (
            {"synthetic-ledger.*": "1.2.3"},
            {"other-plugin.ledger.read": "1.2.3"},
            {"synthetic-ledger.ledger.read": "*"},
        ):
            entry["assistant_action_approvals"] = approval
            (self.root / "plugins.json").write_text(json.dumps({
                "format": 1, "plugins": [entry]}), encoding="utf-8")
            with self.assertRaises(StandaloneConfigurationError):
                _load_plugin_catalog(self.root)

        entry["assistant_action_catalog_enabled"] = "true"
        entry["assistant_action_approvals"] = {}
        (self.root / "plugins.json").write_text(json.dumps({
            "format": 1, "plugins": [entry]}), encoding="utf-8")
        with self.assertRaises(StandaloneConfigurationError):
            _load_plugin_catalog(self.root)

    def test_optional_distribution_propagates_only_exact_version_action_approval(self):
        spec = PluginDistributionSpec(
            name="synthetic-ledger", distribution_name="47flare-synthetic-ledger",
            entry_point_name="synthetic-ledger",
            entry_point_value="synthetic_ledger:create_plugin",
            module_name="synthetic_ledger", manifest_path="synthetic_ledger/manifest.json",
            assistant_action_catalog_enabled=True,
            assistant_action_approvals={
                "synthetic-ledger.ledger.read": "1.2.3",
                "synthetic-ledger.ledger.write": "1.0.0"})
        manifest = types.SimpleNamespace(
            assistant_actions=({"id": "ledger.read", "version": "1.2.3"},
                               {"id": "ledger.write", "version": "1.0.1"}),
            resource_types=(), services=(), permissions=())
        with patch("core.plugin_sources.resolve_installed_plugin", return_value=object()), \
             patch("core.plugin_sources.read_verified_manifest", return_value={}), \
             patch("core.plugin_sources._manifest_for_source", return_value=manifest):
            source = _additional_spec_source(spec)
        self.assertEqual(source.approved_assistant_actions, ("ledger.read",))
        # The allowlist is exact; optional distributions never inherit the
        # dynamic mode that would expose every declared manifest action.
        self.assertFalse(source.assistant_action_catalog_enabled)

        unknown = PluginDistributionSpec(
            name="synthetic-ledger", distribution_name="47flare-synthetic-ledger",
            entry_point_name="synthetic-ledger",
            entry_point_value="synthetic_ledger:create_plugin",
            module_name="synthetic_ledger", manifest_path="synthetic_ledger/manifest.json",
            assistant_action_catalog_enabled=True,
            assistant_action_approvals={"synthetic-ledger.unknown": "1.0.0"})
        with patch("core.plugin_sources.resolve_installed_plugin", return_value=object()), \
             patch("core.plugin_sources.read_verified_manifest", return_value={}), \
             patch("core.plugin_sources._manifest_for_source", return_value=manifest):
            with self.assertRaises(PluginDistributionError):
                _additional_spec_source(unknown)

    def test_platform_context_catalog_requires_approved_port_and_valid_binding(self):
        initialize_standalone_instance(self.root)
        entry = {
            "name": "synthetic-ledger",
            "distribution_name": "47flare-synthetic-ledger",
            "entry_point_name": "synthetic-ledger",
            "entry_point_value": "synthetic_ledger:create_plugin",
            "module_name": "synthetic_ledger",
            "manifest_path": "synthetic_ledger/manifest.json",
            "port_keys": [], "initialize_on_startup": True,
            "platform_contexts": {"synthetic-ledger.books": "acc_internal_synthetic"},
        }
        (self.root / "plugins.json").write_text(
            json.dumps({"format": 1, "plugins": [entry]}), encoding="utf-8")
        with self.assertRaises(StandaloneConfigurationError):
            _load_plugin_catalog(self.root)
        entry["port_keys"] = ["core.platform_context"]
        entry["platform_contexts"] = {"invalid service": "acc_internal_synthetic"}
        (self.root / "plugins.json").write_text(
            json.dumps({"format": 1, "plugins": [entry]}), encoding="utf-8")
        with self.assertRaises(StandaloneConfigurationError):
            _load_plugin_catalog(self.root)

    def test_host_policy_config_rejects_duplicate_core_policy_owner(self):
        policy = PluginResourceAuthorizationPolicy(
            "sql-manager", "sql-manager.sql", "database", {
                "view": ResourceOperationPolicy(
                    "sql-manager:view", ("sql-manager:view",), ("POST",))})
        spec = PluginDistributionSpec(
            name="sql-manager", distribution_name="47flare-sql-manager-plugin",
            entry_point_name="sql-manager", entry_point_value="sql_manager_plugin:create_plugin",
            module_name="sql_manager_plugin", manifest_path="sql_manager_plugin/manifest.json",
            resource_authorization_policies=(policy,))
        with self.assertRaisesRegex(StandaloneConfigurationError, "conflicts with a Core policy"):
            _resource_authorization_policies_for_specs((spec,))

    def test_customer_storage_allowlist_is_bindable_before_applied_state(self):
        manifest = manifest_from_mapping({
            "name": "sql-manager", "version": "0.7.21",
            "entrypoint": "sql_manager_plugin:create_plugin",
            "api_min": "1.1.0", "api_max": "1.1.0",
            "dependencies": [], "permissions": [],
        })
        approved_port_keys = {
            "sql-manager": frozenset(PluginSource(
                manifest=manifest, loader=lambda: None,
                port_keys=("core.customer_storage",)).port_keys),
        }
        self.assertTrue(_customer_storage_port_is_approved(
            approved_port_keys, "sql-manager", "core.customer_storage"))
        self.assertFalse(_customer_storage_port_is_approved(
            approved_port_keys, "sql-manager", "core.resource_authorization"))
        self.assertFalse(_customer_storage_port_is_approved(
            approved_port_keys, "servers-manager", "core.customer_storage"))

    def test_sql_gateway_readiness_recognizes_both_host_approved_targets(self):
        gateway = types.SimpleNamespace(
            certificates={"cert": "gateway-sql"},
            broker_certificates={"broker-cert": "sql-manager-broker"})
        manager = types.SimpleNamespace(states={"sql-manager": "enabled"})
        for target, permission, operation in (
                ("sql-manager.database", "sql-manager:view", "view"),
                ("sql-manager.database.write", "sql-manager:sql-write", "sql-write")):
            policy = types.SimpleNamespace(
                target_id=target, plugin_id="sql-manager",
                service_key="sql-manager.sql", permission=permission,
                resource_type="database", admin_operation=operation,
                broker_id="sql-manager-broker", gateway_id="gateway-sql")
            self.assertTrue(_sql_gateway_policy_is_ready(
                policy=policy, target_id=target, gateway_host=gateway,
                broker_client=object(), plugin_manager=manager))
            policy.permission = "sql-manager:manage"
            self.assertFalse(_sql_gateway_policy_is_ready(
                policy=policy, target_id=target, gateway_host=gateway,
                broker_client=object(), plugin_manager=manager))

    def test_local_client_context_is_typed_and_bound_to_selected_identity_account(self):
        identity = types.SimpleNamespace(current_identity=lambda: Identity(
            "synthetic-user", "account-a", "client", True))
        access = types.SimpleNamespace(current_context=lambda: {
            "account_id": "account-a", "name": "Synthetic A"})
        self.assertEqual(_standalone_client_context(identity, access),
                         ClientContext("account-a", "account-a"))

        access.current_context = lambda: {"account_id": "account-b"}
        self.assertIsNone(_standalone_client_context(identity, access))

        identity.current_identity = lambda: Identity(
            "synthetic-admin", None, "superadmin", True)
        self.assertIsNone(_standalone_client_context(identity, access))

    def test_local_client_context_fails_closed_when_membership_resolver_fails(self):
        identity = types.SimpleNamespace(current_identity=lambda: Identity(
            "synthetic-user", "account-a", "client", True))

        def unavailable():
            raise RuntimeError("membership resolver unavailable")

        access = types.SimpleNamespace(current_context=unavailable)
        self.assertIsNone(_standalone_client_context(identity, access))

    def test_verified_optional_entrypoint_import_is_allowed(self):
        source = types.SimpleNamespace(manifest=types.SimpleNamespace(
            entrypoint="ticker_gateway:create_plugin"))
        with patch("core.plugin_distributions.is_verified_plugin_module",
                   return_value=True):
            _validate_standalone_imports(
                {"ticker_gateway", "ticker_gateway.plugin"}, (source,))

    def test_host_approval_without_verified_import_is_rejected(self):
        source = types.SimpleNamespace(manifest=types.SimpleNamespace(
            entrypoint="ticker_gateway:create_plugin"))
        with patch("core.plugin_distributions.is_verified_plugin_module",
                   return_value=False):
            with self.assertRaisesRegex(StandaloneConfigurationError,
                                        "outside a verified distribution"):
                _validate_standalone_imports({"ticker_gateway"}, (source,))

    def test_unapproved_optional_import_and_legacy_import_are_rejected(self):
        with self.assertRaisesRegex(StandaloneConfigurationError,
                                    "unapproved optional code"):
            _validate_standalone_imports({"ticker_gateway"}, ())
        with self.assertRaisesRegex(StandaloneConfigurationError,
                                    "legacy code"):
            _validate_standalone_imports({"auth"}, ())

    def test_standalone_composes_enabled_host_approved_ticker_entrypoint(self):
        initialize_standalone_instance(self.root)
        _LocalAuthStore(self.root / "standalone.sqlite3").bootstrap_admin(
            "synthetic-admin", "synthetic-test-password")
        state_store = SQLitePluginStateStore(self.root / "plugin-state.sqlite")
        state_store.initialize_schema()
        state_store.request_state(
            plugin_id="ticker", enabled=True, expected_revision=0,
            idempotency_key="synthetic-ticker-enable",
            actor_id="synthetic-admin", request_id="synthetic-ticker-request",
            dependencies={"ticker": ()}, plugin_version="1.4.0")
        manifest = manifest_from_mapping({
            "name": "ticker", "version": "1.4.0",
            "entrypoint": "ticker_gateway:create_plugin",
            "api_min": "1.1.0", "api_max": "1.1.0",
            "dependencies": [], "permissions": [],
        })

        class _Plugin:
            def register(self, _context):
                return None

            def initialize(self, _context):
                return None

            def shutdown(self, _context):
                return None

        def load_approved_entrypoint():
            sys.modules["ticker_gateway"] = types.ModuleType("ticker_gateway")
            return _Plugin()

        saved_modules = {name: module for name, module in tuple(sys.modules.items())
                         if name == "ticker_gateway" or name.startswith("ticker_gateway.")}
        for name in saved_modules:
            sys.modules.pop(name, None)

        def restore_modules():
            for name in tuple(sys.modules):
                if name == "ticker_gateway" or name.startswith("ticker_gateway."):
                    sys.modules.pop(name, None)
            sys.modules.update(saved_modules)

        self.addCleanup(restore_modules)
        source = PluginSource(manifest=manifest, loader=load_approved_entrypoint,
                              port_keys=("core.plugin_storage", "core.account_context"))
        with patch("core.plugin_sources.core_plugin_sources", return_value=(source,)), \
             patch("core.dashboard.core_plugin_sources", return_value=(source,)), \
             patch("core.plugin_distributions.is_verified_plugin_module",
                   return_value=True):
            app = create_standalone_app(self.root)

        manager = app.extensions["47flare.plugin_manager"]
        self.assertEqual(manager.states["ticker"], "enabled")
        self.assertEqual(app.test_client().get("/core/health").status_code, 200)
        self.assertTrue(callable(manager.services.client_context))
        self.assertTrue(state_store.applied("ticker")["enabled"])

    def setUp(self):
        self.temp = tempfile.TemporaryDirectory(
            prefix="standalone-core-", dir=tempfile.gettempdir())
        self.root = Path(self.temp.name) / "instance"
        self.local_auth_patch = patch.dict(
            sys.modules, {"core.local_auth": _fake_local_auth_module()})
        self.local_auth_patch.start()
        self.addCleanup(self.local_auth_patch.stop)
        self.addCleanup(self.temp.cleanup)

    def _initialized_app(self):
        initialize_standalone_instance(self.root)
        _LocalAuthStore(self.root / "standalone.sqlite3").bootstrap_admin(
            "synthetic-admin", "synthetic-test-password")
        return create_standalone_app(self.root)

    def test_initialize_creates_private_instance_marker_key_and_separate_stores(self):
        root = initialize_standalone_instance(self.root)
        self.assertEqual(root, self.root.resolve())
        self.assertEqual(
            json.loads((root / "standalone.json").read_text()),
            {"format": "47flare-standalone-v1", "database": "standalone.sqlite3",
             "plugin_state_database": "plugin-state.sqlite", "session_key": "session.key"},
        )
        self.assertEqual(len((root / "session.key").read_text().strip()), 64)
        self.assertEqual(len((root / "assistant-actions.key").read_text().strip()), 64)
        self.assertEqual(len(_load_assistant_action_store_key(root)), 32)
        self.assertTrue((root / "standalone.sqlite3").is_file())
        self.assertTrue((root / "plugin-state.sqlite").is_file())

    def test_missing_action_ledger_key_does_not_regenerate_for_existing_state(self):
        root = initialize_standalone_instance(self.root)
        key_path = root / "assistant-actions.key"
        key_path.unlink()
        (root / "assistant-action-state.sqlite3").write_bytes(b"synthetic existing state")
        with self.assertRaisesRegex(StandaloneConfigurationError, "key is missing"):
            initialize_standalone_instance(root)
        self.assertFalse(key_path.exists())

    def test_composition_bootstraps_missing_key_only_for_empty_ledger(self):
        initialize_standalone_instance(self.root)
        _LocalAuthStore(self.root / "standalone.sqlite3").bootstrap_admin(
            "synthetic-admin", "synthetic-test-password")
        key_path = self.root / "assistant-actions.key"
        key_path.unlink()

        app = create_standalone_app(self.root)

        self.assertEqual(len(_load_assistant_action_store_key(self.root)), 32)
        self.assertEqual(app.test_client().get("/core/health").status_code, 200)
        original_key = key_path.read_bytes()
        self.assertEqual(_ensure_assistant_action_store_key(self.root),
                         bytes.fromhex(original_key.decode("ascii").strip()))
        self.assertEqual(key_path.read_bytes(), original_key)

    def test_worker_composition_bootstraps_missing_key_for_empty_ledger(self):
        initialize_standalone_instance(self.root)
        _LocalAuthStore(self.root / "standalone.sqlite3").bootstrap_admin(
            "synthetic-admin", "synthetic-test-password")
        (self.root / "assistant-actions.key").unlink()

        app = create_standalone_app(self.root, worker_mode=True)

        self.assertEqual(len(_load_assistant_action_store_key(self.root)), 32)
        self.assertIsNotNone(app.extensions.get("47flare.plugin_manager"))

    def test_concurrent_key_bootstrap_uses_one_exclusive_winner(self):
        initialize_standalone_instance(self.root)
        _LocalAuthStore(self.root / "standalone.sqlite3").bootstrap_admin(
            "synthetic-admin", "synthetic-test-password")
        key_path = self.root / "assistant-actions.key"
        key_path.unlink()

        with ThreadPoolExecutor(max_workers=8) as pool:
            apps = list(pool.map(
                lambda _index: create_standalone_app(self.root), range(8)))

        keys = [_ensure_assistant_action_store_key(self.root) for _app in apps]
        self.assertEqual(len(set(keys)), 1)
        self.assertEqual(len(keys[0]), 32)
        self.assertEqual(len(key_path.read_text(encoding="ascii").strip()), 64)

    def test_composition_fails_closed_when_ledger_exists_without_key(self):
        initialize_standalone_instance(self.root)
        _LocalAuthStore(self.root / "standalone.sqlite3").bootstrap_admin(
            "synthetic-admin", "synthetic-test-password")
        key_path = self.root / "assistant-actions.key"
        key_path.unlink()
        (self.root / "assistant-action-state.sqlite3").write_bytes(
            b"synthetic existing state")

        with self.assertRaisesRegex(StandaloneConfigurationError,
                                   "key is missing for existing state"):
            create_standalone_app(self.root)

        self.assertFalse(key_path.exists())

    def test_composition_fails_closed_for_orphaned_ledger_wal_or_shm(self):
        initialize_standalone_instance(self.root)
        _LocalAuthStore(self.root / "standalone.sqlite3").bootstrap_admin(
            "synthetic-admin", "synthetic-test-password")
        (self.root / "assistant-actions.key").unlink()

        for suffix in ("-wal", "-shm"):
            with self.subTest(suffix=suffix):
                sidecar = self.root / f"assistant-action-state.sqlite3{suffix}"
                sidecar.write_bytes(b"synthetic existing sidecar")
                with self.assertRaisesRegex(StandaloneConfigurationError,
                                           "key is missing for existing state"):
                    create_standalone_app(self.root)
                self.assertFalse((self.root / "assistant-actions.key").exists())
                sidecar.unlink()

    def test_initializer_and_composition_share_the_same_lock(self):
        initialize_standalone_instance(self.root)
        _LocalAuthStore(self.root / "standalone.sqlite3").bootstrap_admin(
            "synthetic-admin", "synthetic-test-password")
        (self.root / "assistant-actions.key").unlink()

        with ThreadPoolExecutor(max_workers=2) as pool:
            initialize = pool.submit(initialize_standalone_instance, self.root)
            compose = pool.submit(create_standalone_app, self.root)
            self.assertEqual(initialize.result(), self.root.resolve())
            app = compose.result()

        self.assertEqual(app.test_client().get("/core/health").status_code, 200)
        self.assertEqual(len(_load_assistant_action_store_key(self.root)), 32)

    def test_orphaned_ledger_symlink_blocks_key_bootstrap(self):
        initialize_standalone_instance(self.root)
        key_path = self.root / "assistant-actions.key"
        key_path.unlink()
        target = self.root / "synthetic-target"
        target.write_bytes(b"synthetic")
        sidecar = self.root / "assistant-action-state.sqlite3-wal"
        try:
            os.symlink(target, sidecar)
        except (OSError, NotImplementedError):
            self.skipTest("symlink creation is unavailable on this host")

        with self.assertRaisesRegex(StandaloneConfigurationError,
                                   "key is missing for existing state"):
            _ensure_assistant_action_store_key(self.root)
        self.assertFalse(key_path.exists())

    def test_unmanaged_nonempty_root_is_rejected(self):
        self.root.mkdir()
        (self.root / "keep.txt").write_text("preserve")
        with self.assertRaisesRegex(StandaloneConfigurationError, "unmanaged"):
            initialize_standalone_instance(self.root)
        self.assertEqual((self.root / "keep.txt").read_text(), "preserve")

    def test_unbootstrapped_instance_fails_before_app_is_returned(self):
        initialize_standalone_instance(self.root)
        with self.assertRaisesRegex(StandaloneConfigurationError, "bootstrap a Superadmin"):
            create_standalone_app(self.root)

    def test_standalone_composes_core_shell_and_read_only_empty_plugin_manager(self):
        app = self._initialized_app()
        manager = app.extensions["47flare.plugin_manager"]
        self.assertFalse(app.extensions["47flare.google_oidc.enabled"])
        self.assertEqual(manager.sources, {})
        self.assertEqual(manager.trusted_plugins, frozenset())
        self.assertEqual(manager._instances, {})
        self.assertEqual(manager.states, {})
        self.assertIn("core.plugin_storage", manager.services.plugin_ports)
        self.assertIn("core.account_context", manager.services.plugin_ports)
        self.assertIn("core.dns_resolver", manager.services.plugin_ports)
        self.assertIn("core.domain_migration", manager.services.plugin_ports)
        self.assertIn("47flare.domain_migration", app.extensions)
        self.assertEqual(type(manager.services.plugin_ports["core.dns_resolver"]).__name__,
                         "DNSResolver")
        store = manager.services.plugin_ports["core.plugin_storage"].for_plugin(
            "synthetic-plugin")
        with store.transaction() as db:
            db.execute("CREATE TABLE probe(value TEXT)")
        self.assertTrue((self.root / "plugin-data" / "synthetic-plugin" /
                         "plugin.sqlite3").is_file())
        self.assertTrue(app.extensions["47flare.plugin_admin.read_only"])
        self.assertNotIn("FLAREBO_LAB", app.config)
        rules = {(rule.rule, method) for rule in app.url_map.iter_rules()
                 for method in rule.methods if method not in {"HEAD", "OPTIONS"}}
        self.assertIn(("/dashboard/", "GET"), rules)
        self.assertIn(("/dashboard/login", "GET"), rules)
        self.assertIn(("/dashboard/login", "POST"), rules)
        self.assertIn(("/dashboard/logout", "POST"), rules)
        self.assertIn(("/dashboard/admin/plugins", "GET"), rules)
        self.assertIn(("/dashboard/admin/plugins.js", "GET"), rules)
        self.assertIn(("/dashboard/admin/core/domain-migration/status", "GET"), rules)
        self.assertIn(("/dashboard/admin/core/domain-migration/freeze", "POST"), rules)
        self.assertFalse(any(method == "POST" and path.endswith("/state") for path, method in rules))
        self.assertFalse(any("plugin-lifecycle" in path for path, _method in rules))
        self.assertNotIn(("/dashboard/admin/plugin-lifecycle/status", "GET"), rules)

    def test_unapproved_log_viewer_does_not_compose_remote_host_port(self):
        from core import log_viewer_host
        with patch.object(log_viewer_host, "compose_log_viewer_host_port") as compose:
            app = self._initialized_app()
        compose.assert_not_called()
        manager = app.extensions["47flare.plugin_manager"]
        self.assertNotIn("log-viewer", manager.services.plugin_ports)

    def test_standalone_composes_only_a_host_approved_distribution(self):
        initialize_standalone_instance(self.root)
        _LocalAuthStore(self.root / "standalone.sqlite3").bootstrap_admin(
            "synthetic-admin", "synthetic-test-password")
        catalog = {"format": 1, "plugins": [{
            "name": "core2-reference",
            "distribution_name": "47flare-core2-reference-plugin",
            "entry_point_name": "core2-reference",
            "entry_point_value": "flare_core2_reference:create_plugin",
            "module_name": "flare_core2_reference",
            "manifest_path": "flare_core2_reference/manifest.json",
            "port_keys": [],
            "initialize_on_startup": True,
        }]}
        (self.root / "plugins.json").write_text(json.dumps(catalog), encoding="utf-8")
        fake_package = types.ModuleType("flare_core2_reference")
        def create_plugin():
            class Plugin:
                def register(self, context):
                    blueprint = Blueprint("standalone_reference", __name__)
                    @blueprint.get("/reference/status")
                    def status():
                        return {"status": "ok"}
                    context.add_blueprint(blueprint, permission="core:authenticated")
                    context.add_menu_item({"key": "reference.status",
                        "label": {"pt": "Estado", "en": "Status"},
                        "endpoint": "standalone_reference.status"})
                def initialize(self, _context): pass
                def shutdown(self, _context): pass
            return Plugin()
        fake_package.create_plugin = create_plugin
        from core import plugin_sources
        metadata = types.SimpleNamespace(Name="47flare-core2-reference-plugin",
                                         Version="1.0.0")
        verified_distribution = types.SimpleNamespace(metadata=metadata, files=())
        verified = types.SimpleNamespace(distribution=verified_distribution,
            manifest=json.loads((Path(__file__).resolve().parents[1] /
                "sdk/examples/47flare_core2_reference_plugin/flare_core2_reference/manifest.json").read_text()),
            entry_point=types.SimpleNamespace(value="flare_core2_reference:create_plugin"),
            module_name="flare_core2_reference")
        with patch.dict(sys.modules, {"flare_core2_reference": fake_package}), \
             patch.object(plugin_sources, "resolve_installed_plugin", return_value=verified), \
             patch.object(plugin_sources, "read_verified_manifest", return_value=verified.manifest), \
             patch.object(plugin_sources, "load_verified_plugin", return_value=create_plugin()):
            app = create_standalone_app(self.root)
            plugin_manager = app.extensions["47flare.plugin_manager"]
            self.assertEqual(plugin_manager.trusted_plugins, frozenset({"core2-reference"}))
            self.assertEqual(plugin_manager.sources["core2-reference"].manifest.permissions, ())
            self.assertEqual(plugin_manager.states["core2-reference"], "disabled")
            self.assertIn(("/dashboard/admin/plugins/<plugin_id>/state", "POST"), {
                (rule.rule, method) for rule in app.url_map.iter_rules()
                for method in rule.methods if method not in {"HEAD", "OPTIONS"}})

            def browser(current_app):
                client = current_app.test_client()
                with client.session_transaction() as state:
                    state["test_admin"] = True
                    state["_core_csrf_token"] = "synthetic-csrf-token-standalone-test"
                return client

            def state_change(current_app, revision, enabled, key):
                return browser(current_app).post(
                    "/dashboard/admin/plugins/core2-reference/state",
                    json={"enabled": enabled, "expected_revision": revision,
                          "idempotency_key": key},
                    headers={"X-CSRF-Token": "synthetic-csrf-token-standalone-test"})

            anonymous = app.test_client()
            self.assertEqual(anonymous.get("/reference/status").status_code, 404)
            self.assertEqual(browser(app).get("/dashboard/admin/plugins").status_code, 200)
            enabled = state_change(app, 0, True, "reference-enable-001")
            self.assertEqual(enabled.status_code, 200)
            self.assertEqual(enabled.json["status"], "pending")

            app = create_standalone_app(self.root)
            self.assertEqual(app.extensions["47flare.plugin_manager"].states[
                "core2-reference"], "enabled")
            self.assertEqual(app.extensions["47flare.plugin_manager"].menus[0]["key"],
                             "reference.status")
            self.assertEqual(browser(app).get("/reference/status").status_code, 200)
            self.assertEqual(app.test_client().get("/reference/status").status_code, 401)
            dashboard = browser(app).get("/dashboard/")
            self.assertEqual(dashboard.status_code, 200)
            self.assertNotIn(b"Reference status", dashboard.data)
            self.assertNotIn(b"Estado de refer\xc3\xaancia", dashboard.data)
            self.assertNotIn(b'href="/reference/status"', dashboard.data)
            # Dashboard presentation is independent from plugin lifecycle and
            # direct route authorization: the active plugin remains available
            # in Plugin Manager and its authenticated route stays mounted.
            plugin_manager_page = browser(app).get("/dashboard/admin/plugins")
            self.assertEqual(plugin_manager_page.status_code, 200)
            self.assertIn(b"core2-reference", plugin_manager_page.data)
            self.assertEqual(app.extensions["47flare.plugin_manager"].states[
                "core2-reference"], "enabled")
            self.assertEqual(browser(app).get("/reference/status").status_code, 200)
            self.assertEqual(app.test_client().get("/core/health").status_code, 200)

            disabled = state_change(app, 1, False, "reference-disable-001")
            self.assertEqual(disabled.status_code, 200)
            app = create_standalone_app(self.root)
            self.assertEqual(app.test_client().get("/reference/status").status_code, 404)
            self.assertEqual(app.test_client().get("/core/health").status_code, 200)

            reactivated = state_change(app, 2, True, "reference-enable-002")
            self.assertEqual(reactivated.status_code, 200)
            app = create_standalone_app(self.root)
            self.assertEqual(browser(app).get("/reference/status").status_code, 200)

            deactivated_for_removal = state_change(app, 3, False,
                                                   "reference-disable-002")
            self.assertEqual(deactivated_for_removal.status_code, 200)
            app = create_standalone_app(self.root)
            (self.root / "plugins.json").unlink()
            app = create_standalone_app(self.root)
            self.assertEqual(app.extensions["47flare.plugin_manager"].sources, {})
            self.assertEqual(app.test_client().get("/reference/status").status_code, 404)
            self.assertEqual(app.test_client().get("/core/health").status_code, 200)

            (self.root / "plugins.json").write_text(json.dumps(catalog), encoding="utf-8")
            app = create_standalone_app(self.root)
            self.assertEqual(app.extensions["47flare.plugin_manager"].states[
                "core2-reference"], "disabled")
            self.assertEqual(app.test_client().get("/reference/status").status_code, 404)

    def test_standalone_allows_static_host_approved_source_alongside_external_catalog(self):
        initialize_standalone_instance(self.root)
        _LocalAuthStore(self.root / "standalone.sqlite3").bootstrap_admin(
            "synthetic-admin", "synthetic-test-password")
        static_manifest = manifest_from_mapping({
            "name": "ticker", "version": "1.4.0",
            "entrypoint": "ticker_gateway:create_plugin",
            "api_min": "1.1.0", "api_max": "1.1.0",
            "dependencies": [], "permissions": [],
        })
        static_source = PluginSource(
            manifest=static_manifest, loader=lambda: None,
            port_keys=("core.plugin_storage", "core.account_context"),
        )
        with patch("core.plugin_sources.core_plugin_sources",
                   return_value=(static_source,)), \
             patch("core.dashboard.core_plugin_sources",
                   return_value=(static_source,)):
            app = create_standalone_app(self.root)
        manager = app.extensions["47flare.plugin_manager"]
        self.assertEqual(set(manager.sources), {"ticker"})
        self.assertEqual(manager.trusted_plugins, frozenset({"ticker"}))
        self.assertEqual(manager.states["ticker"], "disabled")
        self.assertEqual(app.test_client().get("/core/health").status_code, 200)

    def test_dashboard_manager_and_logout_are_superadmin_only_and_csrf_protected(self):
        app = self._initialized_app()
        client = app.test_client()
        self.assertEqual(client.get("/dashboard/").status_code, 302)
        self.assertEqual(client.get("/dashboard/admin/plugins").status_code, 401)

        with client.session_transaction() as browser_session:
            browser_session["test_admin"] = True
            browser_session["_core_csrf_token"] = "synthetic-csrf-token-for-standalone"
        dashboard = client.get("/dashboard/")
        self.assertEqual(dashboard.status_code, 200)
        self.assertIn(b"Superadmin", dashboard.data)
        plugins = client.get("/dashboard/admin/plugins")
        self.assertEqual(plugins.status_code, 200)
        self.assertIn(b"id=\"plugins-title\"", plugins.data)
        self.assertIn(b'id="plugin-initial-data"', plugins.data)
        self.assertNotIn(b'id="plugin-lifecycle"', plugins.data)
        self.assertEqual(client.post("/dashboard/logout").status_code, 400)
        logout = client.post("/dashboard/logout", headers={
            "X-CSRF-Token": "synthetic-csrf-token-for-standalone"})
        self.assertEqual(logout.status_code, 204)
        self.assertEqual(client.get("/dashboard/").status_code, 302)


if __name__ == "__main__":
    unittest.main(verbosity=2)
