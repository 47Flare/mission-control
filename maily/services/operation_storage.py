"""Maily-owned operation storage across the modular and legacy compositions."""
from __future__ import annotations

from maily.core_adapter import core


def transaction():
    """Return only the plugin-private store in Atlas Core composition."""
    storage = getattr(core, "plugin_storage", None)
    if storage is not None:
        return storage.transaction()
    # Backwards compatibility for the standalone development composition.
    repository = getattr(core, "repository", None)
    if repository is not None:
        return repository.transaction()
    raise RuntimeError("maily_private_storage_unavailable")


def domain_has_any_assignment(domain: str, *, connection=None) -> bool:
    """Check only Maily's explicit service links in modular mode."""
    if getattr(core, "resource_context", None) is not None:
        if connection is None:
            with transaction() as db:
                row = db.execute(
                    "SELECT 1 FROM maily_domain_service_links "
                    "WHERE domain=? COLLATE NOCASE AND state='active' LIMIT 1",
                    (domain,),
                ).fetchone()
        else:
            row = connection.execute(
                "SELECT 1 FROM maily_domain_service_links "
                "WHERE domain=? COLLATE NOCASE AND state='active' LIMIT 1",
                (domain,),
            ).fetchone()
        return row is not None
    hosting = getattr(core, "hosting", None)
    checker = getattr(hosting, "domain_has_any_assignment", None)
    return bool(checker(domain)) if callable(checker) else False
