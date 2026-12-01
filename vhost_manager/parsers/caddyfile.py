from __future__ import annotations

from ..models import (Diagnostic, ObservedEndpoint, ObservedHostname, ObservedRoot,
                      ObservedUpstream, ObservedVirtualHost, _Node)
from ..snapshot import resolve_includes
from ..syntax import MAX_TOKEN_COUNT, parse_nodes, tokenize
from .common import add_syntax_diagnostics, endpoint, safe_hostname, sanitize_redirect, stable_id, upstream


def parse(files: dict[str, str], server_ref: str, diagnostics: list[Diagnostic]):
    roots = [path for path in files if path.endswith("/Caddyfile") or path == "Caddyfile"]
    if not roots:
        roots = sorted(path for path in files if path.endswith(".caddy"))
    ordered = resolve_includes(files, tuple(sorted(roots)), ("import",), diagnostics)
    hosts: list[ObservedVirtualHost] = []
    tokens_used = 0
    for path, content in ordered:
        try:
            tokens = tokenize(content, newlines=True, semicolons=False,
                              max_tokens=MAX_TOKEN_COUNT - tokens_used)
            tokens_used += len(tokens)
            nodes, errors = parse_nodes(tokens, newline_ends=True)
        except ValueError as exc:
            diagnostics.append(Diagnostic(str(exc), "error", path))
            continue
        add_syntax_diagnostics(errors, diagnostics, path)
        for node in nodes:
            if not node.children or not node.args:
                continue
            if node.args[0].startswith(("{", "(")):
                continue
            addresses = " ".join(node.args).split(",")
            names: list[ObservedHostname] = []
            endpoints: list[ObservedEndpoint] = []
            tls: bool | None = None
            tls_reference = None
            for address in addresses:
                address = address.strip()
                parsed, parsed_tls = _site_address(address)
                if parsed:
                    names.extend(ObservedHostname(name, path, node.line) for name in parsed)
                if address:
                    endpoints.append(endpoint(address))
                if parsed_tls is not None:
                    tls = parsed_tls if tls is None else tls or parsed_tls
                    if parsed_tls:
                        tls_reference = "caddy-site-https"
            route_data = {"roots": [], "upstreams": [], "redirects": [], "tls": False,
                          "conditional": False, "file_server": False}
            _walk(node.children, path, route_data, diagnostics, conditional=False, match=None)
            if route_data["file_server"] and not route_data["roots"]:
                diagnostics.append(Diagnostic("document_root_implicit", "info", path, node.line))
            if route_data["tls"]:
                tls = True
                tls_reference = "caddy-tls-directive"
            ident = stable_id("caddy", server_ref, path, node.line, tuple(x.value for x in names))
            hosts.append(ObservedVirtualHost(
                ident, server_ref, "caddy", tuple(sorted(set(names), key=lambda x: x.value)),
                tuple(sorted(set(endpoints), key=lambda x: (x.listener, x.protocol or ""))),
                tuple(route_data["roots"]), tuple(route_data["upstreams"]), (),
                tuple(route_data["redirects"]), tls, route_data["conditional"], path, node.line,
                tls_reference))
    return tuple(hosts)


def _site_address(address: str) -> tuple[tuple[str, ...], bool | None]:
    raw = address.strip()
    if raw.startswith("http://"):
        raw = raw[7:]
        tls = False
    elif raw.startswith("https://"):
        raw = raw[8:]
        tls = True
    else:
        tls = None
    host = raw.split("/", 1)[0]
    if host.startswith(":"):
        tls = host == ":443"
        return (), tls
    if host.startswith("[") and "]" in host:
        return (), tls
    if ":" in host and host.rsplit(":", 1)[1].isdigit():
        port = int(host.rsplit(":", 1)[1])
        tls = (port == 443) if tls is None else tls
        host = host.rsplit(":", 1)[0]
    name = safe_hostname(host)
    if name:
        return (name,), tls
    return (), tls


def _walk(nodes: tuple[_Node, ...], path: str, data: dict, diagnostics: list[Diagnostic], *, conditional: bool,
          match: str | None) -> None:
    for node in nodes:
        if not node.args:
            continue
        directive, args = node.args[0], list(node.args[1:])
        active_match = match
        is_conditional = conditional or directive in {"handle", "handle_path"}
        if args and args[0].startswith("@"):
            active_match = args[0]
            is_conditional = True
        elif directive == "route" and args and args[0].startswith("@"):
            active_match = args[0]
            is_conditional = True
        elif directive in {"handle", "handle_path"} and args:
            active_match = " ".join(args)
        if directive == "root" and args:
            value = args[-1]
            if not _safe_docroot(value):
                diagnostics.append(Diagnostic("document_root_unresolved", "warning", path, node.line))
            else:
                dynamic = _dynamic_value(value)
                data["roots"].append(ObservedRoot(value, "document_root", active_match, path, node.line, dynamic))
                if dynamic:
                    diagnostics.append(Diagnostic("document_root_dynamic", "info", path, node.line))
        elif directive == "reverse_proxy":
            targets = [arg for arg in args if not arg.startswith("@") and not arg.startswith("{")]
            for target in targets:
                item = upstream(target, active_match, is_conditional, path, node.line)
                if item:
                    data["upstreams"].append(item)
                else:
                    # Matchers and transport options are not upstream destinations.
                    if "://" in target or target.startswith("unix:"):
                        diagnostics.append(Diagnostic("upstream_unresolved", "warning", path, node.line))
                        data["conditional"] = True
        elif directive == "redir" and args:
            target_value = args[1] if len(args) > 1 and args[0].startswith("/") else args[0]
            target = sanitize_redirect(target_value)
            if target:
                data["redirects"].append(target)
            else:
                data["conditional"] = True
                diagnostics.append(Diagnostic("redirect_unresolved", "info", path, node.line))
        elif directive == "tls":
            data["tls"] = True
        elif directive == "file_server":
            data["file_server"] = True
        elif directive in {"route", "handle", "handle_path", "group", "@"}:
            data["conditional"] = data["conditional"] or is_conditional
        elif directive in {"file_server", "try_files", "rewrite", "uri", "respond", "reverse_proxy"}:
            data["conditional"] = data["conditional"] or is_conditional
        elif not directive.startswith("@") and directive not in {
                "import", "encode", "header", "header_up", "handle_errors", "log",
                "metrics", "request_body", "vars", "php_fastcgi", "templates", "push",
                "basicauth", "basic_auth"}:
            diagnostics.append(Diagnostic("directive_unsupported", "info", path, node.line))
        if node.children:
            _walk(node.children, path, data, diagnostics,
                  conditional=is_conditional, match=active_match)


def _safe_docroot(path: str) -> bool:
    dynamic = _dynamic_value(path)
    return (len(path) <= 1024 and "\x00" not in path and ".." not in path.split("/")
            and (path.startswith("/") or dynamic)
            and not path.startswith(("http://", "https://")))


def _dynamic_value(value: str) -> bool:
    return "$" in value or ("{" in value and "}" in value)
