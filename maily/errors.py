"""Stable errors shared between the Maily service and its provider adapters."""


class EmailProviderError(Exception):
    """Sanitized failure raised by an Email provider boundary."""
