"""Deterministic, side-effect-free discovery over provider-supplied snapshots."""

from __future__ import annotations

import hashlib
import json
import re
from dataclasses import replace

from .models import (ConfigSnapshot, Diagnostic, DiscoveryResult, ObservedRelation,
                     ObservedRuntime, ObservedUpstream, ObservedWebServerInstance,
                     Provenance, SnapshotProvider,
                     ObservedVirtualHost)
from .parsers import apache, caddyfile, nginx, phpfpm
from .snapshot import SnapshotError, validate_snapshot

SUPPORTED_FORMATS = ("caddyfile", "nginx", "apache", "phpfpm")
MAX_SNAPSHOTS = 16


class DiscoveryEngine:
    def __init__(self, provider: SnapshotProvider):
        if not callable(getattr(provider, "read_snapshot", None)):
            raise TypeError("snapshot_provider_invalid")
        self._provider = provider

    def discover(self, server_ref: str, *, formats: tuple[str, ...] = SUPPORTED_FORMATS) -> DiscoveryResult:
        if not isinstance(server_ref, str) or not re.fullmatch(r"[A-Za-z0-9._:-]{1,160}", server_ref):
            raise ValueError("server_ref_invalid")
        if not isinstance(formats, tuple) or not formats or len(formats) > MAX_SNAPSHOTS:
            raise ValueError("snapshot_format_list_invalid")
        if any(value not in SUPPORTED_FORMATS for value in formats) or len(set(formats)) != len(formats):
            raise ValueError("snapshot_format_list_invalid")
        formats = tuple(sorted(formats))
        diagnostics: list[Diagnostic] = []
        snapshots: list[ConfigSnapshot] = []
        file_sets: dict[str, dict[str, str]] = {}
        for config_format in formats:
            try:
                snapshot = self._provider.read_snapshot(server_ref, config_format)
                files = validate_snapshot(snapshot)
                if snapshot.server_ref != server_ref or snapshot.format != config_format:
                    diagnostics.append(Diagnostic("snapshot_scope_mismatch", "error"))
                    continue
                snapshots.append(snapshot)
                file_sets[config_format] = files
            except SnapshotError as exc:
                diagnostics.append(Diagnostic(exc.code, "error"))
            except Exception:
                # Provider exception text can contain paths, arguments or secrets.
                diagnostics.append(Diagnostic("snapshot_provider_unavailable", "warning"))
        if not snapshots:
            return self._empty(server_ref, diagnostics)

        hosts: list[ObservedVirtualHost] = []
        runtimes: list[ObservedRuntime] = []
        nginx_groups: dict[str, list[tuple[str, int, str]]] = {}
        if "caddyfile" in file_sets:
            try:
                hosts.extend(caddyfile.parse(file_sets["caddyfile"], server_ref, diagnostics))
            except Exception:
                diagnostics.append(Diagnostic("parser_input_invalid", "error"))
        if "nginx" in file_sets:
            try:
                found, nginx_groups = nginx.parse(file_sets["nginx"], server_ref, diagnostics)
                hosts.extend(found)
            except Exception:
                diagnostics.append(Diagnostic("parser_input_invalid", "error"))
        if "apache" in file_sets:
            try:
                hosts.extend(apache.parse(file_sets["apache"], server_ref, diagnostics))
            except Exception:
                diagnostics.append(Diagnostic("parser_input_invalid", "error"))
        if "phpfpm" in file_sets:
            try:
                runtimes.extend(phpfpm.parse(file_sets["phpfpm"], diagnostics))
            except Exception:
                diagnostics.append(Diagnostic("parser_input_invalid", "error"))

        hosts = self._expand_nginx_upstreams(hosts, nginx_groups)
        hosts = self._attach_runtimes(hosts, runtimes, diagnostics)
        relations = self._resolve_relations(hosts, runtimes, diagnostics)
        fingerprint = _fingerprint(file_sets)
        source_files = tuple(sorted({path for files in file_sets.values() for path in files}))
        provider_ids = tuple(sorted({item.provider_id for item in snapshots}))
        snapshot_ids = tuple(sorted({item.snapshot_id for item in snapshots}))
        captured = tuple(sorted({item.captured_at for item in snapshots}))
        if len(captured) > 1:
            diagnostics.append(Diagnostic("snapshot_time_mismatch", "warning"))
        web_servers = tuple(ObservedWebServerInstance(
            hashlib.sha256((server_ref + "\0" + server_type).encode("utf-8")).hexdigest()[:24],
            server_ref, server_type, None, "observed", "unknown",
            tuple(sorted({path for item in snapshots if item.format == source_format
                          for path in file_sets.get(source_format, {})})))
            for server_type, source_format in (("caddy", "caddyfile"), ("nginx", "nginx"), ("apache", "apache"))
            if source_format in file_sets)
        result = DiscoveryResult(
            server_ref, "+".join(formats), fingerprint,
            Provenance("+".join(provider_ids), "+".join(snapshot_ids), "+".join(captured), source_files),
            web_servers,
            tuple(sorted(hosts, key=lambda x: (x.server_type, x.source_file, x.line, x.id))),
            tuple(sorted(runtimes, key=lambda x: (x.source_file, x.line, x.pool or ""))),
            tuple(sorted(relations, key=lambda x: (x.source_id, x.relation, x.evidence_file, x.evidence_line))),
            tuple(sorted(set(diagnostics), key=lambda x: (x.source_file or "", x.line or 0, x.code, x.severity))))
        return result

    @staticmethod
    def _empty(server_ref, diagnostics):
        return DiscoveryResult(server_ref, "", hashlib.sha256(b"").hexdigest(),
                               Provenance("", "", "", ()), (), (), (), (),
                               tuple(sorted(diagnostics, key=lambda x: x.code)))

    @staticmethod
    def _expand_nginx_upstreams(hosts, groups):
        output = []
        for host in hosts:
            upstreams = []
            for item in host.upstreams:
                group_name = item.destination
                group = groups.get(group_name)
                if item.scheme in {"proxy", "http", "https"} and group:
                    for path, line, target in group:
                        from .parsers.common import upstream
                        resolved = upstream(target, item.match, item.conditional, path, line)
                        if resolved:
                            upstreams.append(ObservedUpstream(
                                resolved.destination, "proxy", resolved.port, item.path or resolved.path,
                                item.match, item.conditional, path, line))
                else:
                    upstreams.append(item)
            output.append(replace(host, upstreams=tuple(upstreams)))
        return output

    @staticmethod
    def _attach_runtimes(hosts, runtimes, diagnostics):
        output = []
        for host in hosts:
            attached = []
            for item in host.upstreams:
                if item.scheme != "fastcgi":
                    continue
                matches = [runtime for runtime in runtimes if runtime.listener == item.destination
                           or _same_socket(runtime.listener, item.destination)]
                if len(matches) == 1:
                    attached.extend(matches)
                elif len(matches) > 1:
                    diagnostics.append(Diagnostic("runtime_ambiguous", "warning", item.source_file, item.line))
                else:
                    diagnostics.append(Diagnostic("runtime_not_in_snapshot", "info", item.source_file, item.line))
            output.append(replace(host, runtimes=tuple(sorted(set(attached), key=lambda x: (x.source_file, x.pool or "")))))
        return output

    @staticmethod
    def _resolve_relations(hosts, runtimes, diagnostics):
        endpoints: dict[tuple[str, int | None], list[ObservedVirtualHost]] = {}
        for host in hosts:
            for endpoint in host.endpoints:
                host_name, port = _authority(endpoint.listener)
                if host_name:
                    endpoints.setdefault((host_name, port), []).append(host)
                    if host_name in {"0.0.0.0", "::", "*", ""} and port is not None:
                        endpoints.setdefault(("127.0.0.1", port), []).append(host)
        relations = []
        for host in hosts:
            for item in host.upstreams:
                if item.scheme == "fastcgi":
                    matched = [runtime for runtime in runtimes if runtime.listener == item.destination
                               or _same_socket(runtime.listener, item.destination)]
                    state = "resolved" if len(matched) == 1 else "ambiguous" if len(matched) > 1 else "unresolved"
                    relations.append(ObservedRelation(host.id, _runtime_id(matched[0]) if len(matched) == 1 else None,
                                                      "uses_runtime", state, item.source_file, item.line))
                    if state != "resolved":
                        diagnostics.append(Diagnostic("runtime_reference_" + state, "info", item.source_file, item.line))
                    continue
                target_key = (item.destination.lower(), item.port)
                matched_hosts = endpoints.get(target_key, [])
                # A wildcard listener on the same port may accept the requested loopback destination.
                if not matched_hosts and item.port is not None:
                    matched_hosts = endpoints.get(("0.0.0.0", item.port), [])
                matched_hosts = list({candidate.id: candidate for candidate in matched_hosts}.values())
                if len(matched_hosts) == 1:
                    state, target_id = "resolved", matched_hosts[0].id
                elif len(matched_hosts) > 1:
                    state, target_id = "ambiguous", None
                else:
                    state, target_id = "unresolved", None
                relations.append(ObservedRelation(host.id, target_id, "routes_to_vhost", state,
                                                  item.source_file, item.line))
                if state != "resolved":
                    diagnostics.append(Diagnostic("upstream_reference_" + state, "info", item.source_file, item.line))
        relations = _mark_cycles(relations, diagnostics)
        return relations


def _fingerprint(file_sets: dict[str, dict[str, str]]) -> str:
    digest = hashlib.sha256()
    for config_format, files in sorted(file_sets.items()):
        for path, content in sorted(files.items()):
            digest.update(config_format.encode("ascii"))
            digest.update(b"\0")
            digest.update(path.encode("utf-8"))
            digest.update(b"\0")
            digest.update(content.encode("utf-8"))
            digest.update(b"\0")
    return digest.hexdigest()


def _authority(value: str):
    value = value.strip()
    if value.startswith("unix:"):
        return value, None
    if value.startswith("[") and "]" in value:
        host, _, tail = value[1:].partition("]")
        return host.lower(), int(tail[1:]) if tail.startswith(":") and tail[1:].isdigit() else None
    if ":" in value:
        host, port = value.rsplit(":", 1)
        if port.isdigit():
            return host.lower(), int(port)
    return value.lower(), None


def _same_socket(first: str | None, second: str | None) -> bool:
    if not first or not second:
        return False
    left = first[5:] if first.startswith("unix:") else first
    right = second[5:] if second.startswith("unix:") else second
    return left == right and left.startswith("/")


def _runtime_id(runtime: ObservedRuntime) -> str:
    raw = json.dumps((runtime.source_file, runtime.pool, runtime.listener), separators=(",", ":"))
    return hashlib.sha256(raw.encode("utf-8")).hexdigest()[:24]


def _mark_cycles(relations, diagnostics):
    graph: dict[str, list[str]] = {}
    for relation in relations:
        if relation.relation == "routes_to_vhost" and relation.state == "resolved" and relation.target_id:
            graph.setdefault(relation.source_id, []).append(relation.target_id)
    cyclic: set[str] = set()
    visiting: list[str] = []
    visited: set[str] = set()

    def visit(node):
        if node in visiting:
            cyclic.update(visiting[visiting.index(node):])
            return
        if node in visited:
            return
        visiting.append(node)
        for target in graph.get(node, ()):
            visit(target)
        visiting.pop()
        visited.add(node)

    for node in graph:
        visit(node)
    if cyclic:
        diagnostics.append(Diagnostic("routing_cycle_detected", "warning"))
    return [replace(item, state="inconclusive")
            if item.relation == "routes_to_vhost" and item.source_id in cyclic else item
            for item in relations]
