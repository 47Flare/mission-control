"""Lazy-loadable Filer implementation for Mission Control Core Plugin API v1."""
from collections.abc import Mapping

from .manifest import PLUGIN_MANIFEST
from file_service import FileServiceUnavailable


class FilerPluginError(RuntimeError):
    """Filer configuration or lifecycle is invalid."""


class _ReadServiceSlot:
    """Stable route-facing reference populated only during Core initialize()."""
    def __init__(self):
        self.service = None

    @property
    def available(self):
        return self.service is not None

    def execute(self, *args, **kwargs):
        if self.service is None:
            raise FileServiceUnavailable('file read service unavailable')
        return self.service.execute(*args, **kwargs)


class FilerPlugin:
    def __init__(self):
        self._configured_adapter = None
        self._read_slot = _ReadServiceSlot()

    @staticmethod
    def _config(config):
        if not isinstance(config, Mapping):
            raise FilerPluginError('invalid Filer plugin configuration')
        allowed = {'read_adapter', 'protocol_version'}
        if set(config) - allowed:
            raise FilerPluginError('unknown Filer plugin configuration')
        adapter = config.get('read_adapter')
        if adapter is None:
            if 'protocol_version' in config:
                raise FilerPluginError('protocol version requires an explicit read adapter')
            return None
        if not callable(adapter) or config.get('protocol_version') != 2:
            raise FilerPluginError('Filer requires an explicit HMAC v2 read adapter')
        return adapter

    def register(self, context):
        # Validate everything that could fail before writing to the Core's staged
        # registration context. Core itself commits only after initialize().
        services = context.services
        if services is None:
            raise FilerPluginError('Core services are required')
        ports = getattr(services, 'plugin_ports', {})
        filer_ports = ports.get('filer', {}) if hasattr(ports, 'get') else {}
        adapter = self._config(filer_ports)
        from .api import CoreServicesFileAuthorization
        from .routes import create_blueprint
        request_factory = getattr(context, 'authorization_request_factory', None)
        authorization = CoreServicesFileAuthorization(services, request_factory)
        blueprint = create_blueprint(authorization, self._read_slot)
        context.add_blueprint(blueprint, permission='files:view')
        context.add_permission('files:view')
        context.add_menu_item({
            'plugin': 'filer', 'key': 'files',
            'label': {'pt': 'Ficheiros', 'en': 'Files'},
            'endpoint': 'filer.files_index', 'permission': 'files:view',
        })
        self._configured_adapter = adapter

    def initialize(self, context):
        if self._configured_adapter is not None:
            from file_service import FileReadService
            self._read_slot.service = FileReadService(self._configured_adapter)

    def shutdown(self, context):
        self._read_slot.service = None
        adapter = self._configured_adapter
        self._configured_adapter = None
        close = getattr(adapter, 'close', None)
        if callable(close):
            close()


def create_plugin():
    """Factory expected by Core's lazy_module_factory composition root."""
    return FilerPlugin()


__all__ = ['FilerPlugin', 'FilerPluginError', 'PLUGIN_MANIFEST', 'create_plugin']
