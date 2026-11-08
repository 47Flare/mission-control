"""Temporary compatibility facade for the Maily-owned transaction engine."""
from __future__ import annotations

import sys

try:
    from maily.compatibility import mail_engine_module
    _implementation = mail_engine_module()
except ModuleNotFoundError as exc:
    if exc.name not in {"maily", "maily.services", "maily.services.mail_lab_engine"}:
        raise

    class MailyUnavailable(RuntimeError):
        pass

    def __getattr__(name):
        raise MailyUnavailable("O plugin Maily não está instalado")
else:
    sys.modules[__name__] = _implementation
