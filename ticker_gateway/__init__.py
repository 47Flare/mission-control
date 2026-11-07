"""Transport-neutral Support Center email gateway; no operational adapters."""

from .models import DeliveryState, EmailOrigin, InboundEnvelope, IngestResult
from .service import EmailGateway

__all__ = ['DeliveryState', 'EmailGateway', 'EmailOrigin', 'InboundEnvelope', 'IngestResult']
