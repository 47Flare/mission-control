"""Transport-neutral Support Center email gateway; no operational adapters."""

from .models import DeliveryState, EmailOrigin, InboundEnvelope, IngestResult
from .models import (AttachmentDescriptor, AuthenticatedIdentity, OutboundMessage,
                     ParsedEmail, QueueState, SubmissionResult, TicketMatch)
from .ports import (CoreAuthorizationPort, GatewayStorePort, GatewayUnitOfWork,
                    InboundTransportPort, MailServicePort, SupportCenterPort)
from .plugin import PluginStatus, TickerPlugin
from .core_adapter import TickerCoreV1Adapter
from .configuration import TickerConfig
from .web_contracts import CoreRouteAuthorization, TickerAdminInterface
from .tickets import (PRIORITIES, STATUSES, SQLiteTicketRepository, Ticket,
                      TicketActor, TicketAuthorizationPort, TicketMessage,
                      TicketRepository, TicketService)
from .imap_smtp import IMAPSettings, IMAPTransport, SMTPSettings, SMTPTransport
from .email_templates import RenderedEmail, public_reply, ticket_confirmation


def create_plugin():
    """Core v1 lazy-loader factory. Does not start workers or transports."""
    return TickerCoreV1Adapter(TickerPlugin)

__all__ = [
    'AttachmentDescriptor', 'AuthenticatedIdentity', 'CoreAuthorizationPort',
    'CoreRouteAuthorization', 'DeliveryState', 'EmailOrigin', 'GatewayStorePort',
    'GatewayUnitOfWork', 'InboundEnvelope', 'InboundTransportPort', 'IngestResult',
    'MailServicePort', 'OutboundMessage', 'ParsedEmail', 'PluginStatus', 'QueueState',
    'SubmissionResult', 'SupportCenterPort', 'TickerAdminInterface', 'TickerConfig',
    'TickerCoreV1Adapter', 'TickerPlugin', 'TicketMatch', 'create_plugin',
    'IMAPSettings', 'IMAPTransport', 'PRIORITIES', 'STATUSES', 'SMTPSettings',
    'SMTPTransport', 'SQLiteTicketRepository', 'Ticket', 'TicketActor',
    'TicketAuthorizationPort', 'TicketMessage', 'TicketRepository', 'TicketService',
    'RenderedEmail', 'public_reply', 'ticket_confirmation',
]
