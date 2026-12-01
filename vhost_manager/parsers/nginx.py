from __future__ import annotations

from ..models import (Diagnostic, ObservedEndpoint, ObservedHostname, ObservedRoot,
                      ObservedUpstream, ObservedVirtualHost, _Node)
from ..snapshot import resolve_includes
from ..syntax import MAX_TOKEN_COUNT, parse_nodes, tokenize
from .common import add_syntax_diagnostics, endpoint, safe_hostname, sanitize_redirect, stable_id, upstream


def parse(files: dict[str, str], server_ref: str, diagnostics: list[Diagnostic]):
    roots = tuple(sorted(path for path in files if path.endswith("/nginx.conf") or path == "nginx.conf"))
    if not roots:
        roots = tuple(sorted(path for path in files if path.endswith(".conf")))
    ordered = resolve_includes(files, roots, ("include",), diagnostics)
    parsed: list[tuple[str, tuple[_Node, ...]]] = []
    tokens_used = 0
    for path, content in ordered:
        try:
            tokens = tokenize(content, newlines=False, max_tokens=MAX_TOKEN_COUNT - tokens_used)
            tokens_used += len(tokens)
            nodes, errors = parse_nodes(tokens, newline_ends=False)
        except ValueError as exc:
            diagnostics.append(Diagnostic(str(exc), "error", path))
            continue
        add_syntax_diagnostics(errors, diagnostics, path)
        parsed.append((path, nodes))
    groups: dict[str, list[tuple[str, int, str]]] = {}
    for path, nodes in parsed:
        for node in _walk_http(nodes, allow_root_server=path not in roots):
            if node.args and node.args[0] == "upstream" and len(node.args) > 1:
                name = node.args[1]
                for child in node.children:
                    if child.args and child.args[0] == "server" and len(child.args) > 1:
                        groups.setdefault(name, []).append((path, child.line, child.args[1]))
    hosts: list[ObservedVirtualHost] = []
    for path, nodes in parsed:
        for node in _walk_http(nodes, allow_root_server=path not in roots):
            if not node.args or node.args[0] != "server" or not node.children:
                continue
            names: list[ObservedHostname] = []
            endpoints: list[ObservedEndpoint] = []
            roots_out: list[ObservedRoot] = []
            upstreams: list[ObservedUpstream] = []
            redirects: list[str] = []
            tls: bool | None = None
            tls_reference = None
            conditional = False
            server_names = _directives(node.children, "server_name")
            for item in server_names:
                for raw in item.args[1:]:
                    name = safe_hostname(raw)
                    if name:
                        names.append(ObservedHostname(name, path, item.line))
                    elif raw not in {"_"}:
                        diagnostics.append(Diagnostic("hostname_unresolved", "warning", path, item.line))
            directives = _nested_directives(node.children)
            for item, match, is_conditional in directives:
                if not item.args:
                    continue
                directive, args = item.args[0], list(item.args[1:])
                if directive == "listen" and args:
                    listen = args[0]
                    endpoints.append(endpoint(listen))
                    if "ssl" in args:
                        tls = True
                        tls_reference = "nginx-ssl-listener"
                    elif listen.endswith(":443") or listen == "443":
                        tls = True
                        tls_reference = "nginx-ssl-listener"
                    elif listen.endswith(":80") or listen == "80":
                        tls = False if tls is None else tls
                elif directive in {"root", "alias"} and args:
                    if _safe_path(args[0]):
                        dynamic = "$" in args[0]
                        roots_out.append(ObservedRoot(args[0], "document_root" if directive == "root" else "alias", match, path, item.line, dynamic))
                        if dynamic:
                            diagnostics.append(Diagnostic("document_root_dynamic", "info", path, item.line))
                    else:
                        diagnostics.append(Diagnostic("document_root_unresolved", "warning", path, item.line))
                elif directive in {"proxy_pass", "fastcgi_pass"} and args:
                    target = args[0]
                    kind = "fastcgi" if directive == "fastcgi_pass" else "proxy"
                    item_upstream = upstream(target, match, is_conditional, path, item.line)
                    if item_upstream:
                        group = groups.get(item_upstream.destination)
                        if group:
                            for group_path, group_line, group_target in group:
                                resolved = upstream(group_target, match, is_conditional, group_path, group_line)
                                if resolved:
                                    upstreams.append(ObservedUpstream(
                                        resolved.destination, kind, resolved.port,
                                        item_upstream.path or resolved.path, match, is_conditional,
                                        group_path, group_line))
                        else:
                            upstreams.append(ObservedUpstream(
                                item_upstream.destination, item_upstream.scheme or kind,
                                item_upstream.port, item_upstream.path, match, is_conditional,
                                path, item.line))
                    elif target in groups:
                        for group_path, group_line, group_target in groups[target]:
                            resolved = upstream(group_target, match, is_conditional, group_path, group_line)
                            if resolved:
                                upstreams.append(ObservedUpstream(
                                    resolved.destination, resolved.scheme or kind, resolved.port,
                                    resolved.path, match, is_conditional, group_path, group_line))
                    else:
                        diagnostics.append(Diagnostic("upstream_unresolved", "warning", path, item.line))
                        if "$" in target:
                            conditional = True
                elif directive in {"ssl_certificate", "ssl_certificate_key"}:
                    tls = True
                    tls_reference = "nginx-certificate-directive"
                elif directive == "return" and args:
                    redirect = next((value for value in args if value.startswith(("http://", "https://", "/"))), None)
                    safe = sanitize_redirect(redirect) if redirect else None
                    if safe:
                        redirects.append(safe)
                    else:
                        diagnostics.append(Diagnostic("redirect_unresolved", "warning", path, item.line))
                elif directive in {"if", "map", "rewrite", "try_files"}:
                    conditional = True
                elif directive not in {
                        "server_name", "listen", "include", "server", "upstream", "root", "alias",
                        "proxy_pass", "fastcgi_pass", "ssl_certificate", "ssl_certificate_key", "return",
                        "if", "map", "rewrite", "try_files", "index", "access_log", "error_log",
                        "log_format", "default_type", "types", "sendfile", "keepalive_timeout",
                        "client_max_body_size", "gzip", "charset", "server_tokens"}:
                    diagnostics.append(Diagnostic("directive_unsupported", "info", path, item.line))
            ident = stable_id("nginx", server_ref, path, node.line, tuple(x.value for x in names))
            hosts.append(ObservedVirtualHost(
                ident, server_ref, "nginx", tuple(sorted(set(names), key=lambda x: x.value)),
                tuple(sorted(set(endpoints), key=lambda x: (x.listener, x.protocol or ""))),
                tuple(roots_out), tuple(upstreams), (), tuple(redirects), tls,
                conditional or any(item.conditional for item in upstreams), path, node.line,
                tls_reference))
    return tuple(hosts), groups


def _walk_http(nodes, inside_http=False, allow_root_server=False):
    for node in nodes:
        if node.args and node.args[0] == "stream":
            continue
        current = (inside_http or bool(node.args and node.args[0] == "http")
                   or bool(allow_root_server and node.args and node.args[0] in {"server", "upstream"}))
        if current:
            yield node
        yield from _walk_http(node.children, current, False)


def _directives(nodes, name):
    return [node for node in nodes if node.args and node.args[0] == name]


def _nested_directives(nodes, match=None, conditional=False):
    result = []
    for node in nodes:
        if not node.args:
            result.extend(_nested_directives(node.children, match, conditional))
            continue
        kind = node.args[0]
        local_match = match
        local_conditional = conditional
        if kind in {"location", "if", "limit_except"}:
            local_match = " ".join(node.args[1:])[:256]
            local_conditional = True
        if kind not in {"location", "if", "limit_except"}:
            result.append((node, local_match, local_conditional))
        result.extend(_nested_directives(node.children, local_match, local_conditional))
    return result


def _safe_path(value: str) -> bool:
    return (len(value) <= 1024 and "\x00" not in value and ".." not in value.split("/")
            and (value.startswith("/") or "$" in value)
            and not value.startswith(("http://", "https://")))
