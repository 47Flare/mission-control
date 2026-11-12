"""Explicit standalone composition for a single-Core, no-plugin installation.

The instance bootstrap and login adapters own their SQLite database. This
module only composes their Core services and the existing Dashboard shell.
It never discovers optional packages, imports ``auth.py`` or enables the G62
artifact lifecycle API.
"""
from __future__ import annotations

import argparse
import hashlib
import hmac
import json
import os
from pathlib import Path
import re
import secrets
import stat
import sys

from .contracts import DashboardPreferencesSnapshot, DashboardReadData
from .plugin_state import SQLitePluginStateStore


_INSTANCE_FORMAT = "47flare-standalone-v1"
_INSTANCE_CONFIG = {
    "format": _INSTANCE_FORMAT,
    "database": "standalone.sqlite3",
    "plugin_state_database": "plugin-state.sqlite",
    "session_key": "session.key",
}
_OPTIONAL_PLUGIN_ROOTS = frozenset({
    "filer_plugin", "maily", "sql_eler", "ticker_gateway", "hosting_plugin",
    "activity_plugin", "plugins",
})


class StandaloneConfigurationError(RuntimeError):
    """The standalone instance is absent, unsafe, or incomplete."""


def _absolute_instance_root(value: str | Path) -> Path:
    raw = Path(value).expanduser()
    if not raw.is_absolute() or ".." in raw.parts:
        raise StandaloneConfigurationError("instance root must be an absolute normalized path")
    if raw.is_symlink():
        raise StandaloneConfigurationError("instance root cannot be a symlink")
    return raw.resolve(strict=False)


def _check_private_path(path: Path, *, directory=False) -> None:
    if path.is_symlink():
        raise StandaloneConfigurationError("standalone files cannot be symlinks")
    if directory:
        if not path.is_dir():
            raise StandaloneConfigurationError("standalone root is not a directory")
    elif not path.is_file():
        raise StandaloneConfigurationError("standalone instance file is missing")
    if os.name != "nt":
        mode = stat.S_IMODE(path.stat().st_mode)
        if mode & 0o077:
            raise StandaloneConfigurationError("standalone instance permissions must exclude group and other")
        if hasattr(os, "geteuid") and path.stat().st_uid != os.geteuid():
            raise StandaloneConfigurationError("standalone instance must be owned by the current service identity")


def _write_new_file(path: Path, data: bytes, mode: int) -> None:
    flags = os.O_WRONLY | os.O_CREAT | os.O_EXCL
    if hasattr(os, "O_NOFOLLOW"):
        flags |= os.O_NOFOLLOW
    descriptor = os.open(path, flags, mode)
    try:
        with os.fdopen(descriptor, "wb", closefd=False) as handle:
            handle.write(data)
            handle.flush()
            os.fsync(handle.fileno())
    finally:
        os.close(descriptor)
    if os.name != "nt":
        os.chmod(path, mode)


def _load_instance(root: Path) -> tuple[dict, str]:
    _check_private_path(root, directory=True)
    config_path = root / "standalone.json"
    key_path = root / "session.key"
    for path in (config_path, key_path):
        _check_private_path(path)
    try:
        config = json.loads(config_path.read_text(encoding="utf-8"))
    except (OSError, UnicodeError, json.JSONDecodeError) as exc:
        raise StandaloneConfigurationError("standalone configuration is invalid") from exc
    if config != _INSTANCE_CONFIG:
        raise StandaloneConfigurationError("standalone configuration does not match the supported format")
    key = key_path.read_text(encoding="ascii").strip()
    if not re.fullmatch(r"[0-9a-f]{64}", key):
        raise StandaloneConfigurationError("standalone session key is invalid")
    return config, key


def initialize_standalone_instance(instance_root: str | Path) -> Path:
    """Create private standalone files and initialize only dedicated SQLite stores.

    Existing identities and keys are never replaced. If the root already has
    unrelated content and no standalone marker, initialization fails closed.
    """
    root = _absolute_instance_root(instance_root)
    if not root.parent.is_dir():
        raise StandaloneConfigurationError("the parent of the standalone root must already exist")
    if not root.exists():
        root.mkdir(mode=0o700)
    elif not (root / "standalone.json").exists() and any(root.iterdir()):
        raise StandaloneConfigurationError("refusing to initialize a non-empty unmanaged directory")
    if os.name != "nt":
        os.chmod(root, 0o700)
    _check_private_path(root, directory=True)

    config_path = root / "standalone.json"
    if config_path.exists():
        _check_private_path(config_path)
        try:
            current = json.loads(config_path.read_text(encoding="utf-8"))
        except (OSError, UnicodeError, json.JSONDecodeError) as exc:
            raise StandaloneConfigurationError("existing standalone configuration is invalid") from exc
        if current != _INSTANCE_CONFIG:
            raise StandaloneConfigurationError("existing standalone configuration is incompatible")
    else:
        _write_new_file(config_path, (json.dumps(_INSTANCE_CONFIG, sort_keys=True) + "\n").encode(), 0o600)

    key_path = root / "session.key"
    if not key_path.exists():
        _write_new_file(key_path, (secrets.token_hex(32) + "\n").encode("ascii"), 0o600)
    _load_instance(root)

    database_path = root / _INSTANCE_CONFIG["database"]
    plugin_state_path = root / _INSTANCE_CONFIG["plugin_state_database"]
    for path in (database_path, plugin_state_path):
        if path.is_symlink():
            raise StandaloneConfigurationError("standalone database cannot be a symlink")

    old_umask = os.umask(0o077) if os.name != "nt" else None
    try:
        from .local_auth import LocalAuthStore
        LocalAuthStore(database_path).initialize_schema()
        from .administration import AdministrationStore
        AdministrationStore(database_path).initialize_schema()
        if os.name != "nt":
            os.chmod(database_path, 0o600)

        plugin_state = SQLitePluginStateStore(plugin_state_path)
        plugin_state.initialize_schema()
        if os.name != "nt":
            os.chmod(plugin_state_path, 0o600)
    finally:
        if old_umask is not None:
            os.umask(old_umask)
    return root


def _standalone_settings_components(instance_root, database_path, key_directory, schemas):
    from collections.abc import Mapping
    from .configuration import ConfigurationSchema, CoreSettingsStore
    from .secret_store import FileSecretKeyProvider, SecretStore

    root = _absolute_instance_root(instance_root)
    raw = Path(key_directory).expanduser()
    if not raw.is_absolute() or raw.is_symlink():
        raise StandaloneConfigurationError("Core settings key directory must be external and absolute")
    try:
        key_path = raw.resolve(strict=True)
    except OSError as exc:
        raise StandaloneConfigurationError("Core settings key directory is unavailable") from exc
    try:
        key_path.relative_to(root)
    except ValueError:
        pass
    else:
        raise StandaloneConfigurationError("Core settings keys must be outside the instance root")
    if not key_path.is_dir():
        raise StandaloneConfigurationError("Core settings key directory is invalid")
    if not isinstance(schemas, Mapping) or not schemas:
        raise StandaloneConfigurationError("explicit typed Core settings schemas are required")
    if any(not isinstance(plugin_id, str) or not isinstance(schema, ConfigurationSchema)
           or schema.plugin_id != plugin_id for plugin_id, schema in schemas.items()):
        raise StandaloneConfigurationError("Core settings schemas are invalid")
    expected_uid = os.geteuid() if os.name == "posix" and hasattr(os, "geteuid") else None
    provider = FileSecretKeyProvider(key_path, expected_uid=expected_uid)
    try:
        provider.active_key()
    except Exception as exc:
        raise StandaloneConfigurationError("Core settings key material is unavailable") from exc
    secrets_store = SecretStore(database_path, provider)
    settings_store = CoreSettingsStore(database_path, secrets_store)
    return secrets_store, settings_store, dict(schemas)


def initialize_standalone_settings(instance_root: str | Path,
                                   key_directory: str | Path,
                                   schemas) -> None:
    """Explicitly initialize settings stores and register trusted schemas.

    This function is never called by standalone startup. The operator/host must
    provision the external key directory first; retry is additive and idempotent.
    """
    root = _absolute_instance_root(instance_root)
    config, _session_key = _load_instance(root)
    database_path = root / config["database"]
    _check_private_path(database_path)
    secrets_store, settings_store, definitions = _standalone_settings_components(
        root, database_path, key_directory, schemas)
    secrets_store.initialize_schema()
    settings_store.initialize_schema()
    secrets_store.verify_schema()
    settings_store.verify_schema()
    for schema in definitions.values():
        settings_store.register_schema(schema)


def initialize_standalone_mail_outbox(instance_root: str | Path,
                                      key_directory: str | Path) -> None:
    """Explicitly add the Core mail outbox schema to an initialized instance.

    This administrative operation is never called by application startup. It
    reuses the externally provisioned Core keyring and never creates keys or a
    missing database.
    """
    root = _absolute_instance_root(instance_root)
    config, _session_key = _load_instance(root)
    database_path = root / config["database"]
    _check_private_path(database_path)

    raw = Path(key_directory).expanduser()
    if not raw.is_absolute() or raw.is_symlink():
        raise StandaloneConfigurationError("Core mail key directory must be external and absolute")
    try:
        key_path = raw.resolve(strict=True)
        key_path.relative_to(root)
    except ValueError:
        pass
    except OSError as exc:
        raise StandaloneConfigurationError("Core mail key directory is unavailable") from exc
    else:
        raise StandaloneConfigurationError("Core mail keys must be outside the instance root")
    if not key_path.is_dir():
        raise StandaloneConfigurationError("Core mail key directory is invalid")

    from .secret_store import FileSecretKeyProvider
    from .mail_outbox import CoreMailOutboxStore
    expected_uid = os.geteuid() if os.name == "posix" and hasattr(os, "geteuid") else None
    provider = FileSecretKeyProvider(key_path, expected_uid=expected_uid)
    try:
        provider.active_key()
        outbox = CoreMailOutboxStore(database_path, provider)
        outbox.initialize_schema()
        outbox.verify_schema()
    except StandaloneConfigurationError:
        raise
    except Exception as exc:
        raise StandaloneConfigurationError("Core mail outbox schema initialization failed") from exc


class _StandaloneDashboardReadModel:
    """Core Dashboard projection derived from the current identity and grants."""

    def __init__(self, store, client_access, *, settings_access=None):
        self.store, self.client_access = store, client_access
        self.settings_access = settings_access

    def _has_scoped_settings(self):
        if self.settings_access is None:
            return False
        for plugin_id, schema in self.settings_access.schemas.items():
            for scope in ("account", "user"):
                if not any(scope in field.scopes for field in schema.fields):
                    continue
                try:
                    self.settings_access.read(plugin_id, scope=scope)
                except PermissionError:
                    continue
                return True
        return False

    def read(self, identity):
        if identity.authenticated is not True:
            from flask import abort
            abort(403)
        if identity.role == "client":
            context = self.client_access.current_context()
            if not context or context["account_id"] != identity.account_id:
                from flask import abort
                abort(403)
            tools = ()
            if self.store.has_server_access(identity.subject_id, identity.account_id):
                tools = ({"category": ("Recursos", "Resources"),
                          "name": ("Servidores", "Servers"),
                          "description": ("Recursos associados à conta selecionada.",
                                          "Resources linked to the selected account."),
                          "path": "/dashboard/client/resources", "state": "operational",
                          "icon": "▤"},)
            if self._has_scoped_settings():
                tools += ({"category": ("Core", "Core"),
                           "name": ("Definições", "Settings"),
                           "description": ("Configurações autorizadas da conta e do utilizador.",
                                           "Authorized account and user settings."),
                           "path": "/dashboard/settings", "state": "operational",
                           "icon": "⚙"},)
            contexts = self.client_access.contexts()
            return DashboardReadData(
                tools=tools, client_links=(), client_context={"client": {"id": identity.account_id,
                    "name": context["name"]}}, ticket_access=False, ticket_manage=False,
                unread=0, context_count=len(contexts), admin=False)
        if identity.role != "superadmin":
            from flask import abort
            abort(403)
        tools = [{
                "category": ("Core", "Core"),
                "name": ("Gestor de plugins", "Plugin Manager"),
                "description": ("Catálogo instalado nesta instância Core.",
                                "Installed catalog for this Core instance."),
                "path": "/dashboard/admin/plugins",
                "state": "operational",
                "icon": "◇",
            }, {
                "category": ("Core", "Core"),
                "name": ("Clientes e contas", "Clients and accounts"),
                "description": ("Registar e gerir contas de cliente.",
                                "Create and manage client accounts."),
                "path": "/dashboard/admin/core/accounts",
                "state": "operational",
                "icon": "◫",
            }, {
                "category": ("Core", "Core"),
                "name": ("Utilizadores", "Users"),
                "description": ("Registar utilizadores sem distribuir credenciais.",
                                "Register users without distributing credentials."),
                "path": "/dashboard/admin/core/users", "state": "operational", "icon": "◎",
            }, {
                "category": ("Core", "Core"),
                "name": ("Servidores", "Servers"),
                "description": ("Inventário administrativo por conta.",
                                "Administrative inventory by account."),
                "path": "/dashboard/admin/core/servers", "state": "operational", "icon": "▤",
            }, {
                "category": ("Core", "Core"),
                "name": ("Permissões", "Permissions"),
                "description": ("Consultar e gerir atribuições Core.",
                                "Review and manage Core grants."),
                "path": "/dashboard/admin/core/permissions", "state": "operational", "icon": "◇",
            }, {
                "category": ("Core", "Core"),
                "name": ("Auditoria", "Audit"),
                "description": ("Histórico das alterações administrativas.",
                                "History of administrative changes."),
                "path": "/dashboard/admin/core/audit", "state": "operational", "icon": "≋",
            }]
        if self.settings_access is not None:
            tools.append({
                "category": ("Core", "Core"),
                "name": ("Configurações", "Settings"),
                "description": ("Configurar definições tipadas do Core.",
                                "Configure typed Core settings."),
                "path": "/dashboard/admin/settings", "state": "operational", "icon": "⚙",
            })
        return DashboardReadData(
            tools=tuple(tools),
            client_links=(), client_context=None,
            ticket_access=False, ticket_manage=False, unread=0,
            context_count=0, admin=True,
        )


class _StandalonePreferences:
    """Persist Dashboard pins for the stable Superadmin identity."""

    def __init__(self, store):
        self.store = store

    @staticmethod
    def _scope(identity):
        if (identity.role not in {"superadmin", "client"}
                or identity.authenticated is not True
                or not isinstance(identity.subject_id, str) or not identity.subject_id):
            raise PermissionError("dashboard_preferences_forbidden")
        principal_kind = "admin" if identity.role == "superadmin" else "user"
        principal = principal_kind + ":" + hashlib.sha256(
            identity.subject_id.encode()).hexdigest()
        if identity.role == "superadmin":
            context_id = access_id = "admin"
        else:
            if not isinstance(identity.account_id, str) or not identity.account_id:
                raise PermissionError("dashboard_preferences_forbidden")
            context_id = access_id = "account:" + hashlib.sha256(
                identity.account_id.encode()).hexdigest()
        from .contracts import DashboardPreferenceScope
        return DashboardPreferenceScope(principal, context_id, access_id)

    def read(self, identity, visible_tools):
        scope = self._scope(identity)
        configured, paths = self.store.read_dashboard_pins(scope)
        visible = {item["path"] for item in visible_tools}
        defaults = [item["path"] for item in visible_tools[:4]]
        chosen = paths if configured else defaults
        return DashboardPreferencesSnapshot(
            enabled=True, pinned_paths=tuple(path for path in chosen if path in visible))

    def update(self, identity, path, action, visible_tools):
        scope = self._scope(identity)
        visible = tuple(item["path"] for item in visible_tools)
        self.store.update_dashboard_pin(scope, path, action, visible, visible[:4])


def create_standalone_app(instance_root: str | Path, *, settings_key_directory=None,
                          settings_schemas=None, resource_resolvers=None,
                          service_entitlement_resolver=None,
                          mail_template_store=None):
    """Compose standalone Core; typed settings require an explicit host opt-in."""
    root = _absolute_instance_root(instance_root)
    if (settings_key_directory is None) != (settings_schemas is None):
        raise StandaloneConfigurationError(
            "Core settings require both an external key directory and trusted schemas")
    config, key = _load_instance(root)
    database_path = root / config["database"]
    plugin_state_path = root / config["plugin_state_database"]
    for path in (database_path, plugin_state_path):
        _check_private_path(path)

    from .local_auth import create_local_auth_components
    from .administration import AdministrationStore
    session_key = bytes.fromhex(key)
    rate_limit_key = hmac.digest(session_key, b"47flare-standalone-rate-limit-v1", "sha256")
    auth_options = {}
    if resource_resolvers is not None:
        auth_options["resource_resolvers"] = resource_resolvers
    if service_entitlement_resolver is not None:
        auth_options["service_entitlement_resolver"] = service_entitlement_resolver
    auth = create_local_auth_components(database_path, rate_limit_key=rate_limit_key,
                                        **auth_options)
    administration = AdministrationStore(database_path, **auth_options)
    administration.require_schema()
    administration.synchronize_local_admins()
    if auth.store.admin_exists() is not True:
        raise StandaloneConfigurationError("bootstrap a Superadmin before serving the standalone Dashboard")
    if auth.services.sessions is None:
        raise StandaloneConfigurationError("standalone Core session lifecycle is unavailable")

    settings_access = None
    if settings_key_directory is not None:
        from .configuration import CoreSettingsAccess
        try:
            secrets_store, settings_store, schemas = _standalone_settings_components(
                root, database_path, settings_key_directory, settings_schemas)
            secrets_store.verify_schema()
            settings_store.verify_schema()
            for schema in schemas.values():
                settings_store.verify_registered_schema(schema)

            def actor_ref(identity):
                subject = identity.subject_id
                if not isinstance(subject, str) or not subject:
                    raise ValueError("settings actor is unavailable")
                digest = hmac.new(session_key,
                    b"47flare:core-settings-audit-actor:" + subject.encode("utf-8"),
                    "sha256").hexdigest()
                return "admin-" + digest

            settings_access = CoreSettingsAccess(settings_store, auth.services,
                                                  schemas, actor_ref)
        except Exception as exc:
            raise StandaloneConfigurationError(
                "explicit Core settings composition failed; stores were not migrated") from exc

    plugin_state = SQLitePluginStateStore(plugin_state_path)
    if plugin_state.list():
        raise StandaloneConfigurationError("standalone plugin-state catalog must be empty")

    from .dashboard import create_modular_dashboard_app
    before_modules = set(sys.modules)
    app = create_modular_dashboard_app(
        secret_key=key,
        services=auth.services,
        enabled_plugins=(),
        additional_plugin_specs=(),
        include_core_dashboard_shell=True,
        dashboard_read_model=_StandaloneDashboardReadModel(
            administration, getattr(auth, "client_access", None),
            settings_access=settings_access),
        dashboard_preferences_port=_StandalonePreferences(administration),
        plugin_state_store=plugin_state,
        standalone_root=root,
        local_auth_components=auth,
        csrf_protector=auth.csrf,
        host_config={
            "SESSION_COOKIE_HTTPONLY": True,
            "SESSION_COOKIE_SAMESITE": "Lax",
            # The WSGI entrypoint may set this true only for the trusted HTTPS proxy profile.
            "SESSION_COOKIE_SECURE": False,
            "SESSION_REFRESH_EACH_REQUEST": False,
        },
        template_folder=str(Path(__file__).resolve().parents[1] / "templates"),
        account_selection=getattr(auth, "client_access", None),
    )

    manager = app.extensions.get("47flare.plugin_manager")
    if (manager is None or manager.sources or manager.trusted_plugins
            or manager._instances or manager.states):
        raise StandaloneConfigurationError("standalone Core composed an unexpected plugin catalog")
    if "47flare.plugin_admin.read_only" not in app.extensions:
        raise StandaloneConfigurationError("standalone Plugin Manager is not read-only")
    if any(module in set(sys.modules) - before_modules
           for module in {"auth", "legacy_dashboard_composition", *_OPTIONAL_PLUGIN_ROOTS}):
        raise StandaloneConfigurationError("standalone composition imported legacy or optional code")
    app.extensions["47flare.standalone.config"] = config
    app.extensions["47flare.local_auth_store"] = auth.store
    if mail_template_store is not None:
        from .mail_templates import CoreMailTemplateStore
        if (not isinstance(mail_template_store, CoreMailTemplateStore)
                or mail_template_store.database != database_path.resolve(strict=False)):
            raise StandaloneConfigurationError(
                "Core mail template store must use the standalone Core database")
        try:
            mail_template_store.verify_schema()
        except Exception:
            # A selected template store is never initialized or replaced at
            # application startup. Its failure will make only templated mail
            # unavailable, not prevent the Core Dashboard from starting.
            app.logger.error("Core mail template store unavailable")
        app.extensions["47flare.core_mail_template_store"] = mail_template_store
    if settings_access is not None:
        app.extensions["47flare.core_settings_access"] = settings_access
        app.extensions["47flare.core_settings.enabled"] = True
    from .transactional_mail import CoreTransactionalMailer
    mailer = None
    if settings_access is not None:
        from .mail_settings import has_core_mail_settings_schema
        core_mail_schema = settings_access.schemas.get("core")
        if has_core_mail_settings_schema(core_mail_schema):
            try:
                mailer = CoreTransactionalMailer.from_core_settings(
                    settings_access.store, core_mail_schema,
                    template_registry=mail_template_store)
            except Exception:
                # Core remains available when its optional mail settings or
                # external key material are unavailable. Do not fall back to
                # environment credentials after selecting Core Settings.
                app.logger.error("Core mail settings unavailable; mailer is dormant")
                mailer = CoreTransactionalMailer("", template_registry=mail_template_store)
    if mailer is None:
        mailer = CoreTransactionalMailer.from_environment(
            template_registry=mail_template_store)
    app.extensions["47flare.core_transactional_mailer"] = mailer
    from .administration_routes import register_administration_routes
    register_administration_routes(app, administration, getattr(auth, "client_access", None))
    if mail_template_store is not None:
        from .mail_template_routes import register_core_mail_template_routes
        register_core_mail_template_routes(app, mail_template_store)
    if getattr(auth, "client_access", None) is not None:
        app.extensions["47flare.client_access"] = auth.client_access
    from .standalone_google import register_standalone_google
    google_enabled = register_standalone_google(app, root=root,
        database_path=database_path, store=administration, services=manager.services,
        client_access=getattr(auth, "client_access", None), csrf=auth.csrf, auth_store=auth.store)
    app.extensions["47flare.google_oidc.enabled"] = google_enabled

    @app.context_processor
    def standalone_template_identity():
        identity = manager.services.identity.current_identity()
        return {"core_identity_role": identity.role if identity else None}

    return app


def _serve(instance_root: str | Path, port: int) -> int:
    if type(port) is not int or not 1024 <= port <= 65535:
        raise SystemExit("port must be an integer between 1024 and 65535")
    app = create_standalone_app(instance_root)
    app.run(host="127.0.0.1", port=port, debug=False, use_reloader=False,
            threaded=True)
    return 0


def main(argv=None) -> int:
    parser = argparse.ArgumentParser(prog="python -m core.standalone")
    commands = parser.add_subparsers(dest="command", required=True)
    init = commands.add_parser("init", help="initialize a private Core instance")
    init.add_argument("--instance-root", required=True)
    upgrade = commands.add_parser(
        "upgrade-client-schema", help="apply additive client activation and grant tables")
    upgrade.add_argument("--instance-root", required=True)
    mail_outbox = commands.add_parser(
        "upgrade-mail-outbox", help="explicitly initialize the Core mail outbox schema")
    mail_outbox.add_argument("--instance-root", required=True)
    mail_outbox.add_argument("--key-directory", required=True)
    serve = commands.add_parser("serve", help="serve Core on loopback only")
    serve.add_argument("--instance-root", required=True)
    serve.add_argument("--port", type=int, default=18770)
    args = parser.parse_args(argv)
    if args.command == "init":
        root = initialize_standalone_instance(args.instance_root)
        print(f"Standalone Core storage initialized: {root}")
        print("Bootstrap the first administrator with: python -m core.local_auth_admin bootstrap --database <instance-root>/standalone.sqlite3")
        return 0
    if args.command == "upgrade-client-schema":
        root = _absolute_instance_root(args.instance_root)
        config, _key = _load_instance(root)
        from .administration import AdministrationStore
        store = AdministrationStore(root / config["database"])
        store.initialize_schema()
        store.require_schema()
        print("Additive client activation and grant tables are ready.")
        return 0
    if args.command == "upgrade-mail-outbox":
        initialize_standalone_mail_outbox(args.instance_root, args.key_directory)
        print("Core mail outbox schema is ready; dispatch remains disabled by default.")
        return 0
    return _serve(args.instance_root, args.port)


if __name__ == "__main__":
    raise SystemExit(main())
