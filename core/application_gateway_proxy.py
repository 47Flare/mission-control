"""Private WSGI runtime for the Application Gateway proxy service.

The proxy runs as a separate process from the Core authorization API. Its
configuration is host-owned, local, and permission checked; no browser value
can select a target or upstream.
"""
from __future__ import annotations

import json
import ipaddress
import os
from pathlib import Path
import re
import stat
from urllib.parse import urlsplit

from .application_gateway import (create_gateway_proxy_app, create_mtls_server,
                                 _identifier)


_CONFIG_ENV = "ATLAS_APPLICATION_GATEWAY_PROXY_CONFIG"
_DEFAULT_CONFIG = "/etc/47flare-core-standalone/application-gateway-proxy.json"


def _owned_private_file(path: str | Path, *, private: bool = True) -> Path:
    path = Path(path)
    if not path.is_absolute() or path.is_symlink() or not path.is_file():
        raise ValueError("gateway_proxy_file_invalid")
    if os.name != "nt":
        metadata = path.stat()
        if private and metadata.st_uid != os.geteuid():
            raise ValueError("gateway_proxy_file_owner_invalid")
        if private and stat.S_IMODE(metadata.st_mode) & 0o077:
            raise ValueError("gateway_proxy_file_permissions_invalid")
    return path


def _load_config(config_file: str | Path | None = None):
    config_path = _owned_private_file(
        config_file or os.environ.get(_CONFIG_ENV, _DEFAULT_CONFIG))
    try:
        document = json.loads(config_path.read_text(encoding="utf-8"))
        required = {"format", "gateway_id", "host_authorize_url", "target_upstreams",
                    "target_origins", "target_launch_origins", "target_base_paths",
                    "certificate", "private_key", "host_ca", "session_secret_file",
                    "session_database", "request_timeout", "bind", "port",
                    "server_certificate", "server_private_key", "client_ca",
                    "authorized_client_sha256"}
        optional = {"target_upstream_ca"}
        if (not isinstance(document, dict)
                or set(document) not in (required, required | optional)
                or document["format"] != 1):
            raise ValueError("config_shape")
        _identifier(document["gateway_id"], "gateway_id")
        upstreams = document["target_upstreams"]
        origins = document["target_origins"]
        launch_origins = document["target_launch_origins"]
        base_paths = document["target_base_paths"]
        if (not all(isinstance(item, dict) for item in
                    (upstreams, origins, launch_origins, base_paths))
                or not upstreams or set(upstreams) != set(origins)
                or set(upstreams) != set(launch_origins)
                or set(upstreams) != set(base_paths)):
            raise ValueError("target_shape")
        upstream_ca = document.get("target_upstream_ca", {})
        if (not isinstance(upstream_ca, dict)
                or not set(upstream_ca).issubset(upstreams)
                or any(not isinstance(value, str) for value in upstream_ca.values())):
            raise ValueError("upstream_ca_shape")
        checked_upstream_ca = {
            target: str(_owned_private_file(path, private=False))
            for target, path in upstream_ca.items()
        }
        document["_checked_target_upstream_ca"] = checked_upstream_ca
        for target, upstream in upstreams.items():
            parsed = urlsplit(upstream) if isinstance(upstream, str) else None
            if (not parsed or parsed.scheme not in {"http", "https"} or not parsed.hostname
                    or parsed.username or parsed.password or parsed.query or parsed.fragment):
                raise ValueError("upstream_invalid")
            if (not isinstance(launch_origins[target], list)
                    or not launch_origins[target]
                    or not all(isinstance(item, str) for item in launch_origins[target])):
                raise ValueError("launch_origins_invalid")
        certificate = _owned_private_file(document["certificate"], private=False)
        private_key = _owned_private_file(document["private_key"])
        host_ca = _owned_private_file(document["host_ca"], private=False)
        secret_path = _owned_private_file(document["session_secret_file"])
        secret = secret_path.read_text(encoding="utf-8").strip()
        session_db = Path(document["session_database"])
        server_certificate = _owned_private_file(document["server_certificate"], private=False)
        server_private_key = _owned_private_file(document["server_private_key"])
        client_ca = _owned_private_file(document["client_ca"], private=False)
        fingerprints = document["authorized_client_sha256"]
        bind_address = ipaddress.ip_address(document["bind"])
        if (not session_db.is_absolute()
                or type(document["request_timeout"]) not in (int, float)
                or not isinstance(document["bind"], str)
                or type(document["port"]) is not int or not 1024 <= document["port"] <= 65535
                or not bind_address.is_private or bind_address.is_unspecified
                or bind_address.is_loopback or bind_address.is_multicast
                or bind_address.is_link_local
                or not isinstance(fingerprints, list) or not fingerprints
                or len(fingerprints) > 16
                or any(not isinstance(value, str)
                       or not re.fullmatch(r"[0-9a-f]{64}", value)
                       for value in fingerprints)):
            raise ValueError("runtime_paths_invalid")
    except (OSError, UnicodeError, json.JSONDecodeError, TypeError, ValueError) as exc:
        raise RuntimeError("application_gateway_proxy_configuration_invalid") from exc

    return document


def create_proxy_app(config_file: str | Path | None = None):
    """Load fixed targets and construct the existing Gateway v1 proxy app."""
    document = _load_config(config_file)
    secret = Path(document["session_secret_file"]).read_text(encoding="utf-8").strip()
    app = create_gateway_proxy_app(
        target_upstreams=document["target_upstreams"],
        target_origins=document["target_origins"],
        target_launch_origins={key: tuple(value)
                               for key, value in document["target_launch_origins"].items()},
        target_base_paths=document["target_base_paths"],
        target_upstream_ca_files=document.get("_checked_target_upstream_ca", {}),
        host_authorize_url=document["host_authorize_url"],
        gateway_id=document["gateway_id"],
        certificate=document["certificate"], private_key=document["private_key"],
        host_ca=document["host_ca"], session_secret=secret,
        session_database=document["session_database"],
        request_timeout=document["request_timeout"])
    app.extensions["47flare.application_gateway.target_upstream_ca"] = dict(
        document.get("_checked_target_upstream_ca", {}))
    return app


def serve_proxy(config_file: str | Path | None = None):
    """Serve the existing proxy WSGI app with mandatory, allowlisted mTLS."""
    document = _load_config(config_file)
    proxy_app = create_proxy_app(config_file)
    server = create_mtls_server(
        proxy_app, host=document["bind"], port=document["port"],
        certificate=document["server_certificate"],
        private_key=document["server_private_key"], client_ca=document["client_ca"],
        client_certificate_fingerprints=set(document["authorized_client_sha256"]),
        protect_all_routes=True)
    server.serve_forever()


if __name__ == "__main__":
    serve_proxy()
