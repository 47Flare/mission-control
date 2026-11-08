"""Adapters to the shared Core v1.1 plugin source and secret contracts.

Core modules are imported only when the composition root explicitly asks for a
PluginSource. Nothing in this module starts a provider or accesses secrets on
import/registration.
"""
from importlib import import_module
from collections.abc import Mapping

from .providers.errors import ProviderConfigurationError
from .providers.mariadb import ProtectedCredentialsProvider


class CoreSecretFileCredentialsProvider:
    """Resolve protected credential-file paths through Core SecretProvider.

    CoreConfig carries only server-to-secret-name and server-to-public-CA-path
    mappings. SecretProvider returns a protected file path; the existing
    provider validates file type, owner and mode before parsing credentials.
    """

    def __init__(self, secret_provider, credential_secret_refs, ca_files, *,
                 permission_check=None):
        if not callable(getattr(secret_provider, "get_secret", None)):
            raise ProviderConfigurationError("Core secret provider unavailable")
        if (not isinstance(credential_secret_refs, Mapping)
                or not isinstance(ca_files, Mapping)
                or not credential_secret_refs
                or set(credential_secret_refs) != set(ca_files)):
            raise ProviderConfigurationError("backend SQL credential references unavailable")
        if any(not isinstance(key, str) or not key for key in credential_secret_refs):
            raise ProviderConfigurationError("backend SQL credential references unavailable")
        if any(not isinstance(value, str) or not value for value in credential_secret_refs.values()):
            raise ProviderConfigurationError("backend SQL credential references unavailable")
        self._secrets = secret_provider
        self._refs = dict(credential_secret_refs)
        self._ca_files = dict(ca_files)
        self._permission_check = permission_check

    def __call__(self, server_id):
        secret_name = self._refs.get(server_id)
        if not secret_name:
            raise ProviderConfigurationError("protected SQL credentials unavailable")
        try:
            credential_path = self._secrets.get_secret(secret_name)
        except Exception:
            raise ProviderConfigurationError("protected SQL credentials unavailable") from None
        if not isinstance(credential_path, str) or not credential_path:
            raise ProviderConfigurationError("protected SQL credentials unavailable")
        options = {"permission_check": self._permission_check} if self._permission_check else {}
        return ProtectedCredentialsProvider(
            {server_id: credential_path}, self._ca_files, **options,
        )(server_id)


def create_core_source(*, module_name="sql_eler", catalog_resolver=None,
                       authorization_request_factory=None, provider_factory=None,
                       synthetic_factory=None):
    """Adapt this distribution manifest into the common Core ``PluginSource``.

    The returned loader is lazy: the plugin module is imported only when the
    Core manager calls it after compatibility, allowlist and enablement checks.
    ``module_name`` can be ``plugins.sql_eler`` for a source checkout or
    ``sql_eler`` for the installed distribution.
    """
    contracts = import_module("core.contracts")
    manager = import_module("core.plugins")
    from .plugin import load_manifest

    data = load_manifest()
    manifest = contracts.PluginManifest(
        name=data["name"], version=data["version"], entrypoint=data["entrypoint"],
        api_min=data["api_min"], api_max=data["api_max"],
        dependencies=tuple(data["dependencies"]),
    )
    plugin_options = {
        "catalog_resolver": catalog_resolver,
        "authorization_request_factory": authorization_request_factory,
        "provider_factory": provider_factory,
        "synthetic_factory": synthetic_factory,
    }

    def lazy_loader():
        module = import_module(module_name)
        return module.create_plugin(**plugin_options)

    return manager.PluginSource(manifest=manifest, loader=lazy_loader)
