"""Canonical Mailservice value objects and normalization rules."""
import re
from datetime import datetime, timedelta, timezone

DOMAIN = re.compile(r'(?=.{1,253}\Z)(?:[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?\.)+(?:[a-z]{2,63}|xn--[a-z0-9-]{2,59})\Z')
LOCAL = re.compile(r'[a-z0-9][a-z0-9._+-]{0,63}\Z')
EMAIL = re.compile(r'[a-z0-9][a-z0-9._+-]{0,63}@[a-z0-9.-]+\Z')
MAX_QUOTA = 10 * 1024 ** 3


def normalize_domain(value: str) -> str:
    if not isinstance(value,str): raise ValueError('invalid_domain')
    value=value.strip().lower()
    if not DOMAIN.fullmatch(value): raise ValueError('invalid_domain')
    return value


def validate_quota_value(value) -> int:
    if not isinstance(value,str) or not re.fullmatch(r'\d{1,11}',value):
        raise ValueError('invalid_quota')
    quota=int(value)
    if quota > MAX_QUOTA: raise ValueError('invalid_quota')
    return quota


def source_state(observed):
    try:
        value=datetime.fromisoformat(observed)
        now=datetime.now(timezone.utc)
        if value.tzinfo is None or value > now + timedelta(minutes=1) or now-value > timedelta(hours=24):
            return 'stale'
    except (ValueError,TypeError):
        return 'stale'
    return 'available'
