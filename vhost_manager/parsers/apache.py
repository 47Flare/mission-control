from __future__ import annotations

import re
import shlex

from ..models import Diagnostic, ObservedEndpoint, ObservedHostname, ObservedRoot, ObservedUpstream, ObservedVirtualHost
from ..snapshot import resolve_includes
from .common import endpoint, safe_hostname, sanitize_redirect, stable_id, upstream


def parse(files: dict[str, str], server_ref: str, diagnostics: list[Diagnostic]):
    roots = tuple(sorted(path for path in files if path.endswith("/apache2.conf") or path.endswith("/httpd.conf")))
    if not roots:
        roots = tuple(sorted(path for path in files if path.endswith(".conf")))
    ordered = resolve_includes(files, roots, ("Include", "IncludeOptional"), diagnostics)
    hosts = []
    for path, content in ordered:
        current = None
        section_stack: list[str] = []
        for line_no, raw in _logical_lines(content):
            text = raw.strip()
            if not text:
                continue
            if text.startswith("<") and text.endswith(">"):
                closing = text.startswith("</")
                section = text[2:-1].strip() if closing else text[1:-1].strip()
                tag = section.split(None, 1)[0].lower() if section else ""
                if closing:
                    if not section_stack or section_stack[-1] != tag:
                        diagnostics.append(Diagnostic("syntax_section_mismatch", "error", path, line_no))
                    else:
                        section_stack.pop()
                    if tag == "virtualhost" and current is not None:
                        hosts.append(_finish(current, path, server_ref))
                        current = None
                    continue
                if tag == "virtualhost":
                    if current is not None:
                        diagnostics.append(Diagnostic("syntax_nested_virtualhost", "error", path, line_no))
                    addresses = section[len("VirtualHost"):].split()
                    current = {"line": line_no, "names": [],
                               "endpoints": [endpoint(value) for value in addresses],
                               "roots": [], "upstreams": [], "redirects": [],
                               "tls": None, "tls_reference": None,
                               "conditional": False, "match": None}
                elif current is not None and tag in {"if", "ifmodule", "ifdefine"}:
                    current["conditional"] = True
                elif current is not None and tag in {"location", "locationmatch", "directory", "directorymatch", "files", "filesmatch"}:
                    current["match"] = section.split(None, 1)[1][:256] if " " in section else None
                    current["conditional"] = True
                section_stack.append(tag)
                continue
            try:
                args = shlex.split(raw, comments=True, posix=True)
            except ValueError:
                diagnostics.append(Diagnostic("syntax_invalid_directive", "error", path, line_no))
                continue
            if not args:
                continue
            directive, values = args[0].lower(), args[1:]
            if directive in {"include", "includeoptional"}:
                continue
            if current is None:
                continue
            if any(section.startswith("if") for section in section_stack):
                current["conditional"] = True
            match = current["match"]
            if directive == "servername" and values:
                _add_name(values[0], current, path, line_no, diagnostics)
            elif directive == "serveralias":
                for value in values:
                    for candidate in value.split():
                        _add_name(candidate, current, path, line_no, diagnostics)
            elif directive == "documentroot" and values:
                if _safe_path(values[0]):
                    dynamic = "$" in values[0] or "%" in values[0]
                    current["roots"].append(ObservedRoot(values[0], "document_root", match, path, line_no, dynamic))
                    if dynamic:
                        diagnostics.append(Diagnostic("document_root_dynamic", "info", path, line_no))
                else:
                    diagnostics.append(Diagnostic("document_root_unresolved", "warning", path, line_no))
            elif directive in {"alias", "aliasmatch", "scriptalias", "scriptaliasmatch"} and len(values) >= 2:
                target = values[1]
                if _safe_path(target):
                    dynamic = directive.endswith("match") or "$" in target or "%" in target
                    current["roots"].append(ObservedRoot(target, "alias", values[0], path, line_no, dynamic))
                    if dynamic:
                        diagnostics.append(Diagnostic("document_root_dynamic", "info", path, line_no))
                else:
                    diagnostics.append(Diagnostic("document_root_unresolved", "warning", path, line_no))
            elif directive in {"proxypass", "proxypassmatch"} and len(values) >= 2:
                item = upstream(values[1], values[0], current["conditional"], path, line_no)
                if item:
                    current["upstreams"].append(item)
                else:
                    diagnostics.append(Diagnostic("upstream_unresolved", "warning", path, line_no))
            elif directive == "sethandler" and values:
                handler = " ".join(values)
                socket_match = re.search(r"unix:([^| ]+)\|fcgi://([^ ]+)", handler)
                if socket_match:
                    current["upstreams"].append(ObservedUpstream(
                        "unix:" + socket_match.group(1), "fastcgi", None, None,
                        match, current["conditional"], path, line_no))
                elif "fcgi://" in handler:
                    item = upstream(handler.split("fcgi://", 1)[1], match,
                                    current["conditional"], path, line_no)
                    if item:
                        current["upstreams"].append(ObservedUpstream(
                            item.destination, "fastcgi", item.port, item.path, match,
                            current["conditional"], path, line_no))
                    else:
                        diagnostics.append(Diagnostic("runtime_unresolved", "warning", path, line_no))
            elif directive == "listen" and values:
                current["endpoints"].append(endpoint(values[0]))
                if values[0].endswith(":443") or "https" in {v.lower() for v in values[1:]}:
                    current["tls"] = True
            elif directive == "sslengine" and values:
                current["tls"] = values[0].lower() == "on"
                current["tls_reference"] = "apache-ssl-directive" if current["tls"] else None
            elif directive == "sslcertificatefile":
                current["tls"] = True
                current["tls_reference"] = "apache-certificate-directive"
            elif directive == "sslcertificatekeyfile":
                current["tls"] = True
                current["tls_reference"] = "apache-certificate-directive"
            elif directive in {"redirect", "redirectpermanent", "redirecttemp"} and values:
                redirect = sanitize_redirect(values[-1])
                if redirect:
                    current["redirects"].append(redirect)
                else:
                    diagnostics.append(Diagnostic("redirect_unresolved", "warning", path, line_no))
            elif directive == "rewriterule" and len(values) >= 3 and _is_redirect_rule(values[2]):
                redirect = sanitize_redirect(values[1])
                if redirect:
                    current["redirects"].append(redirect)
                else:
                    current["conditional"] = True
            elif directive in {"rewriterule", "rewritecond", "addhandler", "action"}:
                current["conditional"] = True
            elif directive not in {
                    "servername", "serveralias", "documentroot", "alias", "aliasmatch",
                    "scriptalias", "scriptaliasmatch", "proxypass", "proxypassmatch",
                    "sethandler", "listen", "sslengine", "sslcertificatefile",
                    "sslcertificatekeyfile", "redirect", "redirectpermanent", "redirecttemp",
                    "rewriterule", "rewritecond", "addhandler", "action", "serveradmin",
                    "errorlog", "customlog", "protocols", "ssloptions", "header", "require",
                    "options", "allowoverride", "directoryindex", "proxy-preservehost",
                    "proxytimeout", "timeout", "loglevel", "include", "includeoptional"}:
                diagnostics.append(Diagnostic("directive_unsupported", "info", path, line_no))
        if current is not None:
            diagnostics.append(Diagnostic("syntax_unclosed_virtualhost", "error", path, current["line"]))
        if section_stack:
            diagnostics.append(Diagnostic("syntax_unclosed_section", "error", path))
    return tuple(sorted({item.id: item for item in hosts}.values(), key=lambda x: x.id))


def _add_name(value, current, path, line, diagnostics):
    name = safe_hostname(value)
    if name:
        current["names"].append(ObservedHostname(name, path, line))
    else:
        diagnostics.append(Diagnostic("hostname_unresolved", "warning", path, line))


def _finish(current, path, server_ref):
    ident = stable_id("apache", server_ref, path, current["line"],
                      tuple(x.value for x in current["names"]))
    return ObservedVirtualHost(
        ident, server_ref, "apache", tuple(sorted(set(current["names"]), key=lambda x: x.value)),
        tuple(sorted(set(current["endpoints"]), key=lambda x: (x.listener, x.protocol or ""))),
        tuple(current["roots"]), tuple(current["upstreams"]), (), tuple(current["redirects"]),
        current["tls"], current["conditional"], path, current["line"],
        current["tls_reference"])


def _logical_lines(content: str):
    pending = ""
    first = 1
    for line_no, line in enumerate(content.splitlines(), 1):
        if not pending:
            first = line_no
        if line.rstrip().endswith("\\"):
            pending += line.rstrip()[:-1] + " "
            continue
        yield first, pending + line
        pending = ""
    if pending:
        yield first, pending


def _safe_path(value: str) -> bool:
    return (len(value) <= 1024 and "\x00" not in value and ".." not in value.split("/")
            and (value.startswith("/") or "$" in value or "%" in value))


def _is_redirect_rule(flags: str) -> bool:
    normalized = flags.strip().strip("[]")
    return any(item.strip().lower() == "r" or item.strip().lower().startswith("r=")
               for item in normalized.split(","))
