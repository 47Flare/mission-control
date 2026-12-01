"""Public, immutable DTOs for authorized configuration snapshots and results."""

from __future__ import annotations

from dataclasses import dataclass
from typing import Protocol


@dataclass(frozen=True, slots=True)
class SnapshotFile:
    path: str
    content: str


@dataclass(frozen=True, slots=True)
class ConfigSnapshot:
    snapshot_id: str
    server_ref: str
    provider_id: str
    format: str
    captured_at: str
    files: tuple[SnapshotFile, ...]


class SnapshotProvider(Protocol):
    """Host-owned source. Implementations must not accept paths from callers."""

    def read_snapshot(self, server_ref: str, config_format: str) -> ConfigSnapshot: ...


@dataclass(frozen=True, slots=True)
class Diagnostic:
    code: str
    severity: str
    source_file: str | None = None
    line: int | None = None


@dataclass(frozen=True, slots=True)
class ObservedHostname:
    value: str
    source_file: str
    line: int


@dataclass(frozen=True, slots=True)
class ObservedEndpoint:
    listener: str
    protocol: str | None


@dataclass(frozen=True, slots=True)
class ObservedUpstream:
    destination: str
    scheme: str | None
    port: int | None
    path: str | None
    match: str | None
    conditional: bool
    source_file: str
    line: int


@dataclass(frozen=True, slots=True)
class ObservedRoot:
    path: str
    kind: str
    match: str | None
    source_file: str
    line: int
    dynamic: bool = False


@dataclass(frozen=True, slots=True)
class ObservedRuntime:
    manager: str
    version: str | None
    pool: str | None
    listener: str | None
    user: str | None
    group: str | None
    limits: tuple[tuple[str, str], ...]
    source_file: str
    line: int


@dataclass(frozen=True, slots=True)
class ObservedVirtualHost:
    id: str
    server_ref: str
    server_type: str
    names: tuple[ObservedHostname, ...]
    endpoints: tuple[ObservedEndpoint, ...]
    roots: tuple[ObservedRoot, ...]
    upstreams: tuple[ObservedUpstream, ...]
    runtimes: tuple[ObservedRuntime, ...]
    redirects: tuple[str, ...]
    tls_configured: bool | None
    conditional: bool
    source_file: str
    line: int
    tls_reference: str | None = None


@dataclass(frozen=True, slots=True)
class Provenance:
    provider_id: str
    snapshot_id: str
    captured_at: str
    source_files: tuple[str, ...]


@dataclass(frozen=True, slots=True)
class ObservedWebServerInstance:
    id: str
    server_ref: str
    server_type: str
    version: str | None
    configuration_state: str
    service_state: str
    source_files: tuple[str, ...]


@dataclass(frozen=True, slots=True)
class ObservedRelation:
    source_id: str
    target_id: str | None
    relation: str
    state: str
    evidence_file: str
    evidence_line: int


@dataclass(frozen=True, slots=True)
class DiscoveryResult:
    server_ref: str
    config_format: str
    fingerprint: str
    provenance: Provenance
    web_servers: tuple[ObservedWebServerInstance, ...]
    virtual_hosts: tuple[ObservedVirtualHost, ...]
    runtimes: tuple[ObservedRuntime, ...]
    relations: tuple[ObservedRelation, ...]
    diagnostics: tuple[Diagnostic, ...]


@dataclass(frozen=True, slots=True)
class _Node:
    args: tuple[str, ...]
    children: tuple["_Node", ...]
    line: int
