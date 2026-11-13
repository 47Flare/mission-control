"""Explicit, inert-by-default Ticker plugin configuration."""
from dataclasses import dataclass
from collections.abc import Mapping
from .imap_smtp import IMAPSettings, SMTPSettings


@dataclass(frozen=True)
class TickerConfig:
    enabled: bool = False
    automatic_processing: bool = False
    automatic_delivery: bool = False
    workers_enabled: bool = False
    imap: object | None = None
    smtp: object | None = None
    sender_identity: str | None = None

    @classmethod
    def from_settings(cls, settings):
        """Read only this plugin's official Core settings view."""
        if settings is None:
            return cls()
        getter = getattr(settings, 'get', None)
        secret_getter = getattr(settings, 'get_secret', None)
        if not callable(getter) or not callable(secret_getter):
            raise TypeError('Ticker requires the Core plugin settings view')

        enabled = getter('ticker.enabled', False)
        if type(enabled) is not bool:
            raise ValueError('invalid_ticker_enabled_setting')

        def transport_settings(prefix, settings_type, fields, required_fields):
            values = {field: getter(f'{prefix}.{field}', None) for field in fields}
            password = secret_getter(f'{prefix}.password')
            if not any(values.get(field) is not None for field in required_fields) and not password:
                return None
            if not password:
                raise ValueError(f'{prefix}_secret_unavailable')
            values['password'] = password
            try:
                return settings_type(**{key: value for key, value in values.items()
                                        if value is not None})
            except (TypeError, ValueError) as exc:
                raise ValueError(f'invalid_{prefix}_settings') from exc

        imap = transport_settings('ticker.imap', IMAPSettings,
                                  ('host', 'username', 'mailbox', 'port', 'tls_mode'),
                                  ('host', 'username'))
        smtp = transport_settings('ticker.smtp', SMTPSettings,
                                  ('host', 'username', 'sender', 'sender_name', 'port', 'tls_mode'),
                                  ('host', 'username', 'sender'))
        return cls(enabled=enabled, imap=imap, smtp=smtp,
                   sender_identity=smtp.sender if smtp else None)

    @classmethod
    def from_mapping(cls, values):
        if not isinstance(values, Mapping):
            raise TypeError('Ticker configuration must be a mapping')
        allowed = {'enabled', 'automatic_processing', 'automatic_delivery', 'workers_enabled', 'imap', 'smtp', 'sender_identity'}
        unknown = set(values) - allowed
        if unknown:
            raise ValueError('unknown Ticker configuration key')
        if any(type(value) is not bool for key, value in values.items()
               if key not in ('imap', 'smtp', 'sender_identity')):
            raise ValueError('Ticker configuration values must be booleans')
        if 'sender_identity' in values and values['sender_identity'] is not None and not isinstance(values['sender_identity'], str):
            raise ValueError('sender_identity must be a string')
        return cls(**dict(values))

    def __post_init__(self):
        if not self.enabled and (self.automatic_processing or self.automatic_delivery):
            raise ValueError('automatic features require an enabled plugin')
        if self.workers_enabled:
            raise ValueError('Ticker workers are not implemented')
