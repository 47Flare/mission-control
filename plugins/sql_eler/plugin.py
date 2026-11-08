"""Core API v1 plugin entry point. Imports and registration have no side effects."""
from dataclasses import dataclass
from collections.abc import Mapping
import json
from pathlib import Path
import re

from .audit import CoreAuditAdapter
from .authorization import CoreAuthorizationAdapter
from .config import PluginConfig, build_provider
from .contracts import (CORE_API_MAJOR, CORE_API_MAX_MINOR_EXCLUSIVE,
                        CORE_API_MIN_MINOR, LegacyCoreDatabaseAPI)
from .service import SqlReadService


def load_manifest():
    return json.loads((Path(__file__).parent / "manifest.json").read_text(encoding="utf-8"))


@dataclass(frozen=True)
class PluginStatus:
    state: str
    reason: str = ""


@dataclass(frozen=True)
class PluginInstance:
    """Deprecated G30 direct loader, retained for import compatibility only."""
    manifest: dict
    enabled: bool
    provider: object = None
    authorization: object = None
    service: object = None

    def create_lab_blueprint(self, context_provider, *, enabled=False):
        if not self.enabled or self.service is None:
            raise RuntimeError("SQL-Eler plugin is disabled")
        from .routes import create_lab_blueprint
        return create_lab_blueprint(self.service, context_provider, enabled=enabled)


class SqlElerCorePlugin:
    """Core v1 lifecycle adapter; Core manager is the sole enablement registry."""

    def __init__(self, *, catalog_resolver=None, authorization_request_factory=None,
                 provider_factory=None, synthetic_factory=None):
        self._catalog_resolver = catalog_resolver
        self._request_factory = authorization_request_factory
        self._provider_factory = provider_factory
        self._synthetic_factory = synthetic_factory
        self._status = PluginStatus("created")
        self._context = None
        self._authorization = None
        self._service = None

    @property
    def status(self):
        return self._status

    def register(self, context):
        self._context = context
        config = context.config
        if context.name != "sql-eler":
            raise ValueError("Core manifest name does not match SQL-Eler plugin id")
        mode = config.get("provider", "disabled")
        if mode not in {"disabled", "synthetic", "mariadb"}:
            raise ValueError("invalid SQL provider configuration")
        if mode == "disabled":
            self._status = PluginStatus("disabled", "provider_disabled")
            return
        ports = getattr(context.services, "plugin_ports", {})
        sql_ports = ports.get("sql-eler") if hasattr(ports, "get") else None
        if sql_ports is not None:
            def port(name, fallback):
                if isinstance(sql_ports, Mapping):
                    return sql_ports.get(name, fallback)
                return getattr(sql_ports, name, fallback)
            self._catalog_resolver = port("catalog_resolver", self._catalog_resolver)
            self._request_factory = port("authorization_request_factory", self._request_factory)
            self._provider_factory = port("provider_factory", self._provider_factory)
            self._synthetic_factory = port("synthetic_factory", self._synthetic_factory)
        if not callable(self._catalog_resolver):
            self._status = PluginStatus("unavailable", "catalog_contract_missing")
            return

        from .authorization import CoreV1AuthorizationAdapter
        from .audit import CoreAuditAdapter
        from .service import SqlReadService

        self._authorization = CoreV1AuthorizationAdapter(
            context.services, self._catalog_resolver,
            authorization_request_factory=self._request_factory,
        )
        if self._provider_factory is not None:
            provider = self._provider_factory(config, context.services)
        elif mode == "mariadb" and config.get("mariadb_enabled", False) is True:
            from .core_adapter import CoreSecretFileCredentialsProvider
            from .database_provider import SqlDatabaseProvider
            from .providers.mariadb import MariaDBAdapterFactory
            secrets = getattr(context, "secrets", None)
            if secrets is None:
                secrets = getattr(context.services, "secrets", None)
            credentials = CoreSecretFileCredentialsProvider(
                secrets, config.get("credential_secret_refs"), config.get("ca_files"),
            )
            provider = SqlDatabaseProvider(
                mode="mariadb", mariadb_enabled=True,
                mariadb_factory=MariaDBAdapterFactory(credentials),
            )
        else:
            plugin_config = PluginConfig(
                enabled=True, provider=mode,
                mariadb_enabled=config.get("mariadb_enabled", False),
            )
            provider = build_provider(
                plugin_config,
                synthetic_factory=self._synthetic_factory,
                credential_files=config.get("credential_files"),
                ca_files=config.get("ca_files"),
            )
        self._service = SqlReadService(
            authorizer=self._authorization, adapter_factory=provider.open,
            audit_event=CoreAuditAdapter(context.services.audit),
        )
        from .core_routes import create_core_blueprint
        blueprint = create_core_blueprint(self._service, self._authorization)
        context.add_menu_item({
            "key": "sql-eler.database-manager",
            "label": {"pt": "Bases de dados", "en": "Databases"},
            "endpoint": "sql_eler.index", "permission": "databases:view",
        })
        context.add_blueprint(blueprint, url_prefix="/dashboard/sql",
                              permission="databases:view")
        self._status = PluginStatus("ready", mode)

    def initialize(self, _context):
        # Provider creation is lazy: no network, credentials, or driver access here.
        if self._status.state == "created":
            raise RuntimeError("plugin was not registered")

    def shutdown(self, _context):
        self._service = None
        self._authorization = None
        self._context = None
        self._status = PluginStatus("stopped")


def create_plugin(*, catalog_resolver=None, authorization_request_factory=None,
                  provider_factory=None, synthetic_factory=None):
    return SqlElerCorePlugin(
        catalog_resolver=catalog_resolver,
        authorization_request_factory=authorization_request_factory,
        provider_factory=provider_factory,
        synthetic_factory=synthetic_factory,
    )


def _legacy_manifest():
    manifest = load_manifest()
    manifest.update({
        "id": "org.47flare.database-manager",
        "core_api": {"major": 1, "minimum_minor": 0, "maximum_minor_exclusive": 2},
        "routes": {"automatic_registration": False, "default_enabled": False,
                   "lab_prefix": "/dashboard/lab/sql",
                   "operations": ["GET tables", "GET table columns", "GET table rows"]},
        "permissions": [{"id": "databases.view", "scope": "account + hosting + database", "required": True}],
        "menus": [{"id": "databases", "permission": "databases.view", "automatic_registration": False}],
        "configuration": {"provider": {"default": "disabled"}, "enabled": {"default": False}},
        "dependencies": {"other_plugins": [], "python": ">=3.11"},
    })
    return manifest


def load_plugin(core_api=None, config=None, *, audit_sink=None,
                synthetic_factory=None, credential_files=None, ca_files=None,
                permission_check=None, connector=None, limits=None):
    """Deprecated G30 loader; new Core integrations must use create_plugin()."""
    config = config or PluginConfig()
    manifest = _legacy_manifest()
    if not config.enabled:
        return PluginInstance(manifest, False)
    if not isinstance(core_api, LegacyCoreDatabaseAPI):
        raise ValueError("legacy Core API contract is required")
    match = re.fullmatch(r"(\d+)\.(\d+)(?:\.\d+)?", str(getattr(core_api, "api_version", "")))
    version = tuple(map(int, match.groups())) if match else None
    if (version is None or version[0] != CORE_API_MAJOR
            or not CORE_API_MIN_MINOR <= version[1] < CORE_API_MAX_MINOR_EXCLUSIVE):
        raise ValueError("incompatible legacy Core plugin API version")
    provider = build_provider(config, synthetic_factory=synthetic_factory,
                              credential_files=credential_files, ca_files=ca_files,
                              permission_check=permission_check, connector=connector,
                              limits=limits)
    authorization = CoreAuthorizationAdapter(core_api)
    service = SqlReadService(
        authorizer=authorization, adapter_factory=provider.open,
        audit_event=CoreAuditAdapter(audit_sink or core_api.record_database_audit),
    )
    return PluginInstance(manifest, True, provider, authorization, service)
