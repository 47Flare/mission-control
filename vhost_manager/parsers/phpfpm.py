from __future__ import annotations

import re

from ..models import Diagnostic, ObservedRuntime

_LIMIT_KEYS = {
    "pm", "pm.max_children", "pm.start_servers", "pm.min_spare_servers",
    "pm.max_spare_servers", "pm.max_requests", "pm.process_idle_timeout",
    "request_terminate_timeout", "listen.backlog",
}


def parse(files: dict[str, str], diagnostics: list[Diagnostic]):
    runtimes: list[ObservedRuntime] = []
    for path, content in sorted(files.items()):
        if "/pool.d/" not in path and not path.endswith(".pool"):
            continue
        current = None
        values: dict[str, str] = {}
        start = 1

        def finish():
            if not current:
                return
            listener = values.get("listen")
            user = values.get("user")
            group = values.get("group")
            if listener and ("\x00" in listener or ".." in listener.split("/")):
                diagnostics.append(Diagnostic("runtime_listener_invalid", "warning", path, start))
                safe_listener = None
            else:
                safe_listener = listener[:512] if listener else None
            version = _version(path, safe_listener)
            limits = tuple(sorted((key, value[:64]) for key, value in values.items()
                                  if key in _LIMIT_KEYS and _safe_scalar(value)))
            runtimes.append(ObservedRuntime(
                "php-fpm", version, current, safe_listener,
                user[:128] if user and _safe_scalar(user) else None,
                group[:128] if group and _safe_scalar(group) else None,
                limits, path, start))

        for line_no, line in enumerate(content.splitlines(), 1):
            text = line.strip()
            if not text or text.startswith((";", "#")):
                continue
            section = re.fullmatch(r"\[([^]\r\n]{1,128})\]", text)
            if section:
                finish()
                current = section.group(1).strip()
                if current.lower() == "global":
                    current = None
                values = {}
                start = line_no
                continue
            if current is None:
                continue
            match = re.match(r"^([A-Za-z0-9_.\[\]-]{1,128})\s*=\s*(.*?)\s*$", text)
            if not match:
                diagnostics.append(Diagnostic("runtime_directive_unparsed", "warning", path, line_no))
                continue
            key, value = match.groups()
            if key.lower().startswith("env[") or "password" in key.lower() or "secret" in key.lower():
                continue
            if key in {"listen", "user", "group"} or key in _LIMIT_KEYS:
                value = _unquote(value)
                if _safe_scalar(value):
                    values[key] = value
                else:
                    diagnostics.append(Diagnostic("runtime_value_rejected", "warning", path, line_no))
        finish()
    return tuple(sorted(runtimes, key=lambda x: (x.source_file, x.pool or "")))


def _unquote(value: str) -> str:
    if len(value) >= 2 and value[0] == value[-1] and value[0] in "\"'":
        return value[1:-1]
    return value.split(";", 1)[0].strip()


def _safe_scalar(value: str) -> bool:
    return len(value) <= 512 and "\x00" not in value and "\n" not in value and "\r" not in value


def _version(path: str, listener: str | None) -> str | None:
    match = re.search(r"/php/(\d+\.\d+)/", path)
    if not match and listener:
        match = re.search(r"php(\d+\.\d+)-fpm", listener)
    return match.group(1) if match else None
