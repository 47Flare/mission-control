"""Standalone smoke for the current Atlas verified distribution resolver.

Run from outside both checkouts with the Atlas checkout and an installed wheel
target on PYTHONPATH. Arguments: installed target directory.
"""
from pathlib import Path
import sys

from core.app import create_core_app
from core.contracts import (AuthorizationDecision, AuthorizationRequest,
                            CoreServices, Identity)
from core.csrf import SessionCSRF
from core.plugin_sources import PluginDistributionSpec, core_plugin_sources


class IdentityProvider:
    def current_identity(self):
        return Identity("resolver-smoke", "account-smoke", "client")


class AuthorizationProvider:
    def authorize(self, request: AuthorizationRequest):
        return AuthorizationDecision(True)


class AuditProvider:
    def emit(self, event, fields):
        return None


def main():
    target = Path(sys.argv[1]).resolve(strict=True)
    if str(target) not in sys.path:
        sys.path.insert(0, str(target))
    spec = PluginDistributionSpec(
        name="sql-manager",
        distribution_name="47flare-sql-manager-plugin",
        entry_point_name="sql-manager",
        entry_point_value="flare_sql_manager:create_plugin",
        module_name="flare_sql_manager",
        manifest_path="flare_sql_manager/manifest.json",
        port_keys=("sql-manager.sql", "core.service_entitlements",
                   "core.account_context", "core.account_directory",
                   "core.plugin_storage", "core.resource_authorization",
                   "sql-manager.signon"),
        resource_read_types=("database",),
    )
    sources = core_plugin_sources(allow_source_tree=False,
                                  additional_plugin_specs=(spec,))
    source = next((item for item in sources if item.manifest.name == "sql-manager"), None)
    assert source is not None, "official resolver did not accept installed distribution"
    services = CoreServices(
        identity=IdentityProvider(), authorization=AuthorizationProvider(),
        audit=AuditProvider(), client_context=lambda: None,
    )
    app = create_core_app(
        secret_key="resolver-smoke-session-key-minimum-32-bytes",
        services=services, sources=(source,), trusted_plugins={"sql-manager"},
        enabled_plugins={"sql-manager"}, csrf_protector=SessionCSRF(),
    )
    assert app.extensions["47flare.plugin_manager"].states["sql-manager"] == "enabled"
    client = app.test_client()
    assert client.get("/core/health").status_code == 200
    assert client.get("/sql-manager").status_code == 503  # no SQL provider/service configured

    disabled = create_core_app(
        secret_key="resolver-smoke-session-key-minimum-32-bytes",
        services=services, sources=(source,), trusted_plugins={"sql-manager"},
        enabled_plugins=(), csrf_protector=SessionCSRF(),
    )
    assert disabled.extensions["47flare.plugin_manager"].states["sql-manager"] == "disabled"
    assert disabled.test_client().get("/sql-manager").status_code == 404
    assert disabled.test_client().get("/core/health").status_code == 200
    print("official resolver: accepted; enabled route fail-closed without provider; disabled lifecycle: OK")


if __name__ == "__main__":
    main()
