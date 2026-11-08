"""Safe, public error vocabulary for optional plugin adapters."""


class AdapterUnavailable(RuntimeError):
    """A required adapter is unavailable; code is safe to expose to the host."""

    ALLOWED_CODES = frozenset({
        'core_unavailable', 'support_unavailable', 'mail_service_unavailable',
        'store_unavailable', 'adapter_temporarily_unavailable',
    })

    def __init__(self, code='adapter_temporarily_unavailable'):
        if code not in self.ALLOWED_CODES:
            raise ValueError('unknown adapter availability code')
        self.code = code
        super().__init__(code)
