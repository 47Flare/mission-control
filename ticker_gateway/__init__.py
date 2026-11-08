"""Transport-neutral Support Center email gateway; no operational adapters."""

from .models import DeliveryState, EmailOrigin, InboundEnvelope, IngestResult
from .models import (AttachmentDescriptor, AuthenticatedIdentity, OutboundMessage,
                     ParsedEmail, QueueState, SubmissionResult, TicketMatch)
from .ports import (CoreAuthorizationPort, GatewayStorePort, GatewayUnitOfWork,
                    InboundTransportPort, MailServicePort, SupportCenterPort)
from .plugin import PluginStatus, TickerPlugin
from .configuration import TickerConfig
from .web_contracts import CoreRouteAuthorization, TickerAdminInterface

__all__ = [
    'AttachmentDescriptor', 'AuthenticatedIdentity', 'CoreAuthorizationPort',
    'CoreRouteAuthorization', 'DeliveryState', 'EmailOrigin', 'GatewayStorePort',
    'GatewayUnitOfWork', 'InboundEnvelope', 'InboundTransportPort', 'IngestResult',
    'MailServicePort', 'OutboundMessage', 'ParsedEmail', 'PluginStatus', 'QueueState',
    'SubmissionResult', 'SupportCenterPort', 'TickerAdminInterface', 'TickerConfig',
    'TickerPlugin', 'TicketMatch',
]
