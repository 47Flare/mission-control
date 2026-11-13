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
    def from_core(cls, values, secret_provider=None):
        """Normalize future Atlas config; secrets are fetched separately, never echoed."""
        if not isinstance(values,Mapping): raise TypeError('Ticker configuration must be a mapping')
        values=dict(values)
        values.pop('configuration_version',None)
        for key,settings_type in (('imap',IMAPSettings),('smtp',SMTPSettings)):
            raw=values.get(key)
            if raw is None: continue
            if not isinstance(raw,Mapping): raise ValueError(f'invalid_{key}_configuration')
            raw=dict(raw)
            if 'password' in raw: raise ValueError(f'{key}_secret_must_not_be_in_configuration')
            secret_key=raw.pop('password_secret',f'ticker.{key}.password')
            if secret_key != f'ticker.{key}.password': raise ValueError(f'{key}_secret_reference_invalid')
            getter=getattr(secret_provider,'get_secret',None)
            password=getter(secret_key) if getter else None
            if not password: raise ValueError(f'{key}_secret_unavailable')
            raw['password']=password
            values[key]=settings_type(**raw)
        return cls.from_mapping(values)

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
