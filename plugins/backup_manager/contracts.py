"""Backup Manager wire and resource shapes (Core APIs remain unchanged)."""
from __future__ import annotations

from dataclasses import dataclass
from typing import Mapping, Protocol, Sequence


@dataclass(frozen=True)
class BackupScope:
    subject_id: str
    owner_account_id: str
    access_account_id: str
    delegated: bool


class ResourceView(Protocol):
    id: str
    type: str
    account_id: str
    status: str
    metadata: Mapping[str, object]


class ResourceRegistryView(Protocol):
    def discover(self, resource_type: str, *, permission: str): ...
    def get(self, resource_id: str, *, permission: str): ...


class ExecutorClient(Protocol):
    def stream_backup(self, site_resource_id: str,
                      database_resource_ids: Sequence[str]): ...
