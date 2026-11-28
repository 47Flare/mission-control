"""Run a host-pinned, measure-only Filer WSGI service over private TLS."""
from __future__ import annotations

import argparse
import json
import os
from pathlib import Path
import re
import ssl
import stat
import sys
from socketserver import ThreadingMixIn
from wsgiref.simple_server import WSGIServer, WSGIRequestHandler, make_server

ROOT = Path("/var/lib/47flare-hosting-storage/synthetic")
STATE = Path("/var/lib/47flare-hosting-storage/agent-state")
CONFIG = Path("/etc/47flare/filer-storage-agent")
PRIVATE_IP = "10.50.0.101"
PROFILES = {
    "a": {"port": 9450, "user": "flare-filer-meter-a"},
    "b": {"port": 9451, "user": "flare-filer-meter-b"},
}
ID = re.compile(r"^[0-9a-f]{32}$")


class MeasureOnlyReader:
    """Expose only the one read-only operation needed by customer storage."""

    def __init__(self, engine):
        self.engine = engine

    def execute(self, actor, operation, path="", *, audit_context=None, **args):
        if operation != "measure" or path != "" or args:
            raise PermissionError("operation unavailable")
        return self.engine.measure_storage(actor, audit_context=audit_context)


class ThreadingWSGIServer(ThreadingMixIn, WSGIServer):
    daemon_threads = True
    allow_reuse_address = False


class QuietHandler(WSGIRequestHandler):
    def log_message(self, _format, *args):
        # No request bodies, identifiers, client headers, or payloads in logs.
        return


def _private_regular(path: Path, *, mode_mask: int, owner: int) -> None:
    if path.is_symlink() or not path.is_file():
        raise ValueError("agent_configuration_invalid")
    info = path.stat()
    mode = stat.S_IMODE(info.st_mode)
    # Host-owned configuration and keys are immutable to the service identity:
    # root owns them and grants read-only access through the profile group.
    root_group_readonly = (info.st_uid == 0 and info.st_gid == os.getegid()
                           and mode == 0o440)
    service_private = info.st_uid == owner and not mode & mode_mask
    if not (root_group_readonly or service_private):
        raise ValueError("agent_configuration_permissions_invalid")


def _private_directory(path: Path, *, owner: int, write_mask: int) -> None:
    if path.is_symlink() or not path.is_dir():
        raise ValueError("agent_storage_invalid")
    info = path.stat()
    mode = stat.S_IMODE(info.st_mode)
    root_group_readonly = (info.st_uid == 0 and info.st_gid == os.getegid()
                           and mode == 0o550 and not mode & write_mask)
    service_private = info.st_uid == owner and not mode & 0o077
    if not (root_group_readonly or service_private):
        raise ValueError("agent_storage_permissions_invalid")


def _load_profile(profile: str) -> dict:
    if profile not in PROFILES:
        raise ValueError("agent_profile_invalid")
    path = CONFIG / (profile + ".json")
    owner = os.geteuid()
    if os.name != "nt":
        import pwd
        if pwd.getpwuid(owner).pw_name != PROFILES[profile]["user"]:
            raise ValueError("agent_profile_identity_invalid")
    _private_regular(path, mode_mask=0o077, owner=owner)
    value = json.loads(path.read_text(encoding="utf-8"))
    expected = {"format", "hosting_id", "bind_ip", "port", "root", "state_dir",
                "key_file", "certificate", "private_key"}
    if (not isinstance(value, dict) or set(value) != expected
            or type(value.get("format")) is not int or value["format"] != 1):
        raise ValueError("agent_configuration_invalid")
    fixed = {
        "bind_ip": PRIVATE_IP,
        "port": PROFILES[profile]["port"],
        "root": str(ROOT / profile / "root"),
        "state_dir": str(STATE / profile),
        "key_file": str(CONFIG / (profile + ".hmac")),
        "certificate": str(CONFIG / (profile + ".crt")),
        "private_key": str(CONFIG / (profile + "-server.key")),
    }
    if (type(value["port"]) is not int or value["bind_ip"] != fixed["bind_ip"]
            or any(value[key] != fixed[key] for key in fixed if key != "port")
            or value["port"] != fixed["port"]
            or not isinstance(value["hosting_id"], str)
            or not ID.fullmatch(value["hosting_id"])):
        raise ValueError("agent_configuration_invalid")
    root = Path(value["root"])
    state_dir = Path(value["state_dir"])
    # The measured tree is root-owned and group-readable only; a compromised
    # meter identity must not be able to chmod or replace it.
    _private_directory(root, owner=0, write_mask=0o222)
    _private_directory(state_dir, owner=owner, write_mask=0o077)
    for name in ("key_file", "private_key"):
        _private_regular(Path(value[name]), mode_mask=0o077, owner=owner)
    cert = Path(value["certificate"])
    if cert.is_symlink() or not cert.is_file():
        raise ValueError("agent_tls_invalid")
    return value


def serve(profile: str) -> None:
    # Isolated Python mode excludes the script directory; add only the
    # root-owned, fixed deployment directory containing this agent's modules.
    code_root = "/opt/47flare/filer-storage-agent"
    if code_root not in sys.path:
        sys.path.insert(0, code_root)

    # Keep the Linux-only Filer modules out of the Windows development import
    # path; runtime still loads these exact bundled modules on the Linux CT.
    from agent import Engine
    from file_transport import ReadOnlyAgentProtocol, ReadOnlyAgentWSGI
    from nonce_guard import SQLiteNonceGuard

    config = _load_profile(profile)
    key = Path(config["key_file"]).read_bytes()
    if len(key) < 32:
        raise ValueError("agent_key_invalid")
    state = Path(config["state_dir"])
    engine = Engine(config["root"], str(state / "audit.jsonl"),
                    hosting_id=config["hosting_id"])
    try:
        nonce = SQLiteNonceGuard(state / "nonces.sqlite3")
        protocol = ReadOnlyAgentProtocol(key, config["hosting_id"],
                                         MeasureOnlyReader(engine), nonce)
        application = ReadOnlyAgentWSGI(protocol, max_concurrent=2)
        server = make_server(config["bind_ip"], config["port"], application,
                             server_class=ThreadingWSGIServer,
                             handler_class=QuietHandler)
        context = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
        context.minimum_version = ssl.TLSVersion.TLSv1_2
        context.load_cert_chain(config["certificate"], config["private_key"])
        server.socket = context.wrap_socket(server.socket, server_side=True)
        server.serve_forever(poll_interval=0.5)
    finally:
        engine.close()


def main() -> None:
    parser = argparse.ArgumentParser()
    parser.add_argument("--profile", required=True, choices=tuple(PROFILES))
    args = parser.parse_args()
    serve(args.profile)


if __name__ == "__main__":
    main()
