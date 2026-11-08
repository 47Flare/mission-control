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
        self.gateway = EmailGateway(
            store=store, core=core, support=support, mail_service=mail_service,
            automatic_processing=self.config.automatic_processing,
            automatic_delivery=self.config.automatic_delivery,
            enabled=self.config.enabled,
        )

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
            routes_mounted=False,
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
