"""Temporary compatibility facade for the Maily-owned locked write transport."""
from __future__ import annotations

import sys

try:
    from maily.compatibility import stalwart_write_module
    _implementation = stalwart_write_module()
except ModuleNotFoundError as exc:
    if exc.name not in {"maily", "maily.adapters", "maily.adapters.stalwart_write"}:
        raise
    OPERATIONAL_WRITES_ENABLED = False
    TEST_WRITE_AUTHORIZED = False
    TEST_WRITE_SCOPE = {}
    C4_ATOMIC_ID_PRECONDITION_VERIFIED = False

    class MailyUnavailable(RuntimeError):
        pass

    def __getattr__(name):
        if name in {"OPERATIONAL_WRITES_ENABLED", "TEST_WRITE_AUTHORIZED",
                    "TEST_WRITE_SCOPE", "C4_ATOMIC_ID_PRECONDITION_VERIFIED"}:
            return globals()[name]
        raise MailyUnavailable("O plugin Maily não está instalado")
else:
    sys.modules[__name__] = _implementation
