"""Independent plugin entry point with optional, explicitly injected adapters."""
from dataclasses import dataclass
from collections.abc import Mapping

from .configuration import TickerConfig
from .errors import AdapterUnavailable
from .models import IngestResult
from .service import EmailGateway
from .workers import WorkerRuntime
from .imap_smtp import IMAPSettings, IMAPTransport, SMTPSettings, SMTPTransport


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
                 mail_service=None, inbound_transport=None, ticket_service=None):
        self.config = config or TickerConfig()
        self.store = store
        self.core = core
        self.support = support
        self.mail_service = mail_service
        # An interface-only port is not an operational transport implementation.
        self.inbound_transport = inbound_transport
        self.ticket_service = ticket_service
        self.audit_sink = None
        self.ticket_repository = None
        self._resource_registry = None
        self._account_context_resolver = None
        self.resource_registration_available = False
        self.imap_transport = None
        self.smtp_transport = None
        self.worker_runtime = WorkerRuntime()
        self.lifecycle_state = 'created'
        self._routes_registered = False
        self._core_context = None
        self.assistant_actions_registered = ()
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
        settings = getattr(context, 'settings', None)
        if settings is not None:
            self.config = TickerConfig.from_settings(settings)
            self.config = TickerConfig(enabled=self.config.enabled,
                                       automatic_processing=self.config.automatic_processing,
                                       automatic_delivery=self.config.automatic_delivery,
                                       workers_enabled=self.config.workers_enabled,
                                       imap=self.config.imap, smtp=self.config.smtp,
                                       sender_identity=self.config.sender_identity)
            self._rebuild_gateway()
        if self.config.imap:
            settings=self.config.imap if isinstance(self.config.imap,IMAPSettings) else IMAPSettings(**dict(self.config.imap))
            self.imap_transport = IMAPTransport(settings)
        if self.config.smtp:
            settings=self.config.smtp if isinstance(self.config.smtp,SMTPSettings) else SMTPSettings(**dict(self.config.smtp))
            self.smtp_transport = SMTPTransport(settings)
        if self.config.imap or self.config.smtp:
            self.config = TickerConfig(enabled=self.config.enabled,
                                       automatic_processing=self.config.automatic_processing,
                                       automatic_delivery=self.config.automatic_delivery,
                                       workers_enabled=self.config.workers_enabled,
                                       sender_identity=self.config.sender_identity)

        from .routes import create_admin_blueprint
        from .ticket_authorization import CoreTicketAuthorization
        from .tickets import TicketService
        from .ticket_routes import create_ticket_blueprint

        blueprint = create_admin_blueprint(self._admin_status)
        context.add_blueprint(blueprint, policies={'status': 'ticker:manage'})
        context.add_permission('ticker:view')
        context.add_permission('ticker:create')
        context.add_permission('ticker:reply')
        context.add_permission('ticker:admin')
        services = getattr(context, 'services', None)
        self.audit_sink = getattr(services, 'audit', None)
        ports = getattr(services, 'plugin_ports', {}) if services is not None else {}
        self._account_context_resolver = (
            ports.get('core.account_context') if isinstance(ports, Mapping) else None)
        identity_service = getattr(services, 'identity', None)
        identity_provider = getattr(identity_service, 'current_identity', lambda: None)
        if self.ticket_service is None:
            storage = ports.get('core.plugin_storage') if isinstance(ports, Mapping) else None
            self._resource_registry = getattr(context, 'resources', None)
            if storage is not None and callable(getattr(storage, 'connect', None)) and services is not None:
                authorization = CoreTicketAuthorization(services, identity_provider)
                from .tickets import SQLiteTicketRepository
                self.ticket_repository = SQLiteTicketRepository(storage)
                self.ticket_service = TicketService(
                    self.ticket_repository, authorization,
                    resource_registry=self._resource_registry,
                    account_context_resolver=self._account_context_resolver,
                    audit_sink=self.audit_sink)
        elif isinstance(self.ticket_service, TicketService):
            # Preserve injected domain services while giving the standard
            # TicketService implementation the Core-owned audit port.
            if getattr(self.ticket_service, 'audit_sink', None) is None:
                self.ticket_service.audit_sink = self.audit_sink
            if (getattr(self.ticket_service, 'account_context_resolver', None) is None
                    and callable(self._account_context_resolver)):
                self.ticket_service.account_context_resolver = self._account_context_resolver
            self._resource_registry = getattr(context, 'resources', None)
        ticket_bp = create_ticket_blueprint(self.ticket_service, identity_provider, self.smtp_transport)
        context.add_blueprint(ticket_bp, policies={
            'ticket_list': {'GET': 'ticker:view'},
            'ticket_new': {'GET': 'ticker:create'},
            'ticket_create': {'POST': 'ticker:create'},
            'ticket_detail': {'GET': 'ticker:view'},
            'ticket_reply': {'POST': 'ticker:reply'},
            'ticket_note': {'POST': 'ticker:manage'},
            'ticket_update': {'POST': 'ticker:manage'},
            'ticket_assign': {'POST': 'ticker:manage'},
            'ticket_unassign': {'POST': 'ticker:manage'},
            'triage_list': {'GET': 'ticker:manage'},
            'triage_resolve': {'POST': 'ticker:manage'},
            'outbox_list': {'GET': 'ticker:manage'},
            'outbox_reconcile': {'POST': 'ticker:manage'},
            'outbox_dispatch': {'POST': 'ticker:manage'},
        })
        context.add_menu_item({
            'key': 'ticker.tickets',
            'label': {'pt': 'Tickets', 'en': 'Tickets'},
            'endpoint': 'ticker_tickets.ticket_list',
            'permission': 'ticker:view',
        })
        self.assistant_actions_registered = ()
        if self.config.enabled and self.ticket_service is not None:
            from .assistant_actions import register_assistant_actions
            self.assistant_actions_registered = register_assistant_actions(
                context, self.ticket_service, self.gateway)
        self._routes_registered = True
        self.lifecycle_state = 'registered'

    def initialize(self, context):
        """Run versioned private-store migrations; never starts external resources."""
        if self.lifecycle_state != 'registered' or context is not self._core_context:
            raise RuntimeError('Ticker plugin must be registered with this Core context first')
        if self.ticket_repository is not None:
            self.ticket_repository.initialize()
        self.resource_registration_available = self._resource_registry is not None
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
            'ticket_storage_available': self.ticket_repository is not None,
            'resource_registry': (self.ticket_service.resource_registration_status
                                  if self.ticket_service is not None else 'unavailable'),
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
            self._emit_gateway_failure('unavailable', reason_code=(
                'integration_not_configured' if exc.code in {'mail_service_unavailable', 'core_unavailable'}
                else 'upstream_unavailable'))
            return IngestResult('unavailable', envelope.origin.source_key, reason=exc.code)
        except Exception:
            self._emit_gateway_failure('failed')
            raise

    def _emit_gateway_failure(self, result, reason_code=None):
        sink = self.audit_sink
        emit_log = getattr(sink, 'emit_log', None)
        if not callable(emit_log):
            return False
        fields = {
            'category': 'operations', 'result': result, 'severity': 'error',
            'metadata': {'service': 'ticker.email_gateway', 'operation': 'inbound_process',
                         'feature': 'email_gateway'},
        }
        if reason_code:
            fields['reason_code'] = reason_code
        return bool(emit_log('gateway.processing_failed', fields))

    def prepare_public_reply(self, message_id):
        if not self.config.enabled:
            return 'disabled'
        if not self.status.store_available:
            return 'unavailable'
        try:
            result = self.gateway.prepare_public_reply(message_id)
        except AdapterUnavailable:
            self._emit_gateway_failure('unavailable', 'upstream_unavailable')
            return 'unavailable'
        if result == 'enqueue_failed':
            self._emit_gateway_failure('failed')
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
            result = self.gateway.dispatch_one(outbox_id)
        except AdapterUnavailable:
            self._emit_gateway_failure('unavailable', 'upstream_unavailable')
            return 'adapter_temporarily_unavailable'
        if result in {'failed', 'uncertain'}:
            self._emit_gateway_failure(result)
        return result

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
