"""Independent plugin entry point with optional, explicitly injected adapters."""
from dataclasses import dataclass

from .configuration import TickerConfig
from .errors import AdapterUnavailable
from .models import IngestResult
from .service import EmailGateway
from .workers import WorkerRuntime


@dataclass(frozen=True)
class PluginStatus:
    enabled: bool
    automatic_processing_enabled: bool
    automatic_delivery_enabled: bool
    store_available: bool
    core_available: bool
    support_available: bool
    mail_service_available: bool
    inbound_transport_available: bool
    routes_mounted: bool
    workers_running: bool


class TickerPlugin:
    """Plugin may be loaded without peer plugins; missing capabilities fail closed."""

    def __init__(self, *, config=None, store=None, core=None, support=None,
                 mail_service=None, inbound_transport=None):
        self.config = config or TickerConfig()
        self.store = store
        self.core = core
        self.support = support
        self.mail_service = mail_service
        # An interface-only port is not an operational transport implementation.
        self.inbound_transport = inbound_transport
        self.worker_runtime = WorkerRuntime()
        self.lifecycle_state = 'created'
        self._routes_registered = False
        self._core_context = None
        self.gateway = EmailGateway(
            store=store, core=core, support=support, mail_service=mail_service,
            automatic_processing=self.config.automatic_processing,
            automatic_delivery=self.config.automatic_delivery,
            enabled=self.config.enabled,
        )

    def _rebuild_gateway(self):
        self.gateway = EmailGateway(
            store=self.store, core=self.core, support=self.support, mail_service=self.mail_service,
            automatic_processing=self.config.automatic_processing,
            automatic_delivery=self.config.automatic_delivery,
            enabled=self.config.enabled,
        )

    def register(self, context):
        """Core API v1 lifecycle hook: stage routes, permission and navigation."""
        if self.lifecycle_state != 'created':
            raise RuntimeError('Ticker plugin can only register once')
        self._core_context = context
        if context.config:
            self.config = TickerConfig.from_mapping(context.config)
            self._rebuild_gateway()

        from .routes import create_admin_blueprint

        blueprint = create_admin_blueprint(self._admin_status)
        context.add_blueprint(blueprint, permission='ticker:manage')
        context.add_menu_item({
            'key': 'ticker.email_gateway',
            'label': {'pt': 'Gateway de Email', 'en': 'Email Gateway'},
            'endpoint': 'ticker_gateway.status',
            'permission': 'ticker:manage',
        })
        self._routes_registered = True
        self.lifecycle_state = 'registered'

    def initialize(self, context):
        """Core API v1 lifecycle hook; deliberately starts no external resources."""
        if self.lifecycle_state != 'registered' or context is not self._core_context:
            raise RuntimeError('Ticker plugin must be registered with this Core context first')
        self.lifecycle_state = 'initialized'

    def shutdown(self, context):
        """Core API v1 lifecycle hook; safe and idempotent before workers exist."""
        if self.lifecycle_state == 'stopped':
            return
        self.worker_runtime.stop()
        self.lifecycle_state = 'stopped'

    def _admin_status(self):
        status = self.status
        missing = [name for name, available in (
            ('storage', status.store_available), ('core_authorization', status.core_available),
            ('support_center', status.support_available), ('mail_service', status.mail_service_available),
        ) if not available]
        if not status.inbound_transport_available:
            missing.append('inbound_transport')
        return {
            'enabled': status.enabled,
            'automatic_processing': status.automatic_processing_enabled,
            'automatic_delivery': status.automatic_delivery_enabled,
            'dependencies': {
                'store': status.store_available,
                'core_authorization': status.core_available,
                'support_center': status.support_available,
                'mail_service': status.mail_service_available,
            },
            'inbound_transport': status.inbound_transport_available,
            'missing_dependencies': missing,
            'workers_running': status.workers_running,
            'state': ('disabled' if not status.enabled else
                      'ready' if not missing and status.inbound_transport_available else 'degraded'),
        }

    @property
    def status(self):
        return PluginStatus(
            enabled=self.config.enabled,
            automatic_processing_enabled=self.config.automatic_processing,
            automatic_delivery_enabled=self.config.automatic_delivery,
            store_available=self.store is not None,
            core_available=self.core is not None,
            support_available=self.support is not None,
            mail_service_available=self.mail_service is not None,
            inbound_transport_available=False,
            routes_mounted=self._routes_registered,
            workers_running=self.worker_runtime.status.running,
        )

    def ingest(self, envelope):
        if not self.config.enabled:
            return IngestResult('disabled', envelope.origin.source_key, reason='ticker_disabled')
        if self.store is None:
            return IngestResult('unavailable', envelope.origin.source_key, reason='store_unavailable')
        try:
            return self.gateway.ingest(envelope)
        except AdapterUnavailable as exc:
            return IngestResult('unavailable', envelope.origin.source_key, reason=exc.code)

    def prepare_public_reply(self, message_id):
        if not self.config.enabled:
            return 'disabled'
        if not self.status.store_available:
            return 'unavailable'
        try:
            result = self.gateway.prepare_public_reply(message_id)
        except AdapterUnavailable:
            return 'unavailable'
        if result == 'unavailable' and not self.status.support_available:
            return 'support_unavailable'
        if result == 'unavailable' and not self.status.core_available:
            return 'core_unavailable'
        return result

    def dispatch_one(self, outbox_id):
        if not self.config.enabled:
            return 'disabled'
        if not self.config.automatic_delivery:
            return 'disabled'
        if not self.status.mail_service_available:
            return 'mail_service_unavailable'
        if not self.status.store_available:
            return 'store_unavailable'
        if not self.status.core_available:
            return 'core_unavailable'
        try:
            return self.gateway.dispatch_one(outbox_id)
        except AdapterUnavailable:
            return 'adapter_temporarily_unavailable'

    def reconcile_uncertain(self, administrator, attempt_id, decision, evidence):
        if not self.config.enabled:
            return 'disabled'
        if not self.status.store_available:
            return 'store_unavailable'
        if not self.status.core_available:
            return 'core_unavailable'
        try:
            return self.gateway.reconcile_uncertain(administrator, attempt_id, decision, evidence)
        except AdapterUnavailable:
            return 'adapter_temporarily_unavailable'
