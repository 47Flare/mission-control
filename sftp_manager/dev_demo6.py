"""Explicit single-host DEV adapter for the demo6 integration exercise.

This adapter is disabled unless a Superadmin enables it in plugin settings.
It has no caller-controlled host, path, port, server, or hosting reference.
"""
from __future__ import annotations

import os
from pathlib import Path
import re
import stat

from .agent_client import SftpHTTPSAgent
from .contracts import SftpHosting
from .repository import SQLiteAccessRepository


SERVER_ID = "sharedhost-demo6-dev"
HOSTING_ID = "demo6"
ADMINISTRATIVE_REF = "demo6-dev"
SFTP_ENDPOINT = "192.168.1.101"
SFTP_PORT = 2222
AGENT_ENDPOINT = "https://10.50.0.101:9443"
PRIVATE_ROOT = Path("/etc/47flare/sftp-manager-demo6")
REPOSITORY_PATH = Path("/var/lib/47flare-sftp-manager-demo6/access.sqlite3")


class Demo6HostingResolver:
    def __init__(self, account_id: str, host_key_fingerprint: str):
        if (not isinstance(account_id, str) or not re.fullmatch(r"[A-Za-z0-9_-]{1,128}", account_id)
                or not isinstance(host_key_fingerprint, str)
                or not re.fullmatch(r"SHA256:[A-Za-z0-9+/]{43}", host_key_fingerprint)):
            raise ValueError("demo6_adapter_configuration_invalid")
        self.account_id = account_id
        self.hosting = SftpHosting(
            hosting_id=HOSTING_ID, client_id=account_id, name="demo6",
            primary_domain="demo6.47flare.com", server_id=SERVER_ID,
            server_name="sharedhost (DEV)", endpoint=SFTP_ENDPOINT, port=SFTP_PORT,
            host_key_fingerprint=host_key_fingerprint, state="ACTIVE",
            management_state="ready",
            capabilities=frozenset({"sftp", "public_key_auth", "restricted_account"}),
            administrative_ref=ADMINISTRATIVE_REF)

    def list_authorized(self, identity, client_id, _permission):
        if (getattr(identity, "role", None) != "superadmin"
                or client_id != self.account_id):
            return ()
        return (self.hosting,)

    def list_for_admin(self):
        return (self.hosting,)

    def resolve(self, client_id, hosting_id):
        return self.hosting if (client_id == self.account_id
                                and hosting_id == HOSTING_ID) else None


def build_demo6_bundle(account_id: str, host_key_fingerprint: str):
    """Build fixed DEV-only paths; never creates storage or loads secrets itself."""
    if (os.name == "nt" or not REPOSITORY_PATH.is_file()
            or REPOSITORY_PATH.is_symlink() or REPOSITORY_PATH.parent.is_symlink()
            or not PRIVATE_ROOT.is_dir() or PRIVATE_ROOT.is_symlink()):
        raise ValueError("demo6_repository_not_provisioned")
    uid = os.geteuid()
    repo_dir = REPOSITORY_PATH.parent.stat()
    repo_file = REPOSITORY_PATH.stat()
    private_dir = PRIVATE_ROOT.stat()
    if (repo_dir.st_uid != uid or stat.S_IMODE(repo_dir.st_mode) & 0o077
            or repo_file.st_uid != uid or stat.S_IMODE(repo_file.st_mode) & 0o077
            or private_dir.st_uid != 0 or stat.S_IMODE(private_dir.st_mode) & 0o027):
        raise ValueError("demo6_adapter_permissions_invalid")
    names = ("agent-ca.pem", "core-client.pem", "core-client.key")
    files = tuple(PRIVATE_ROOT / name for name in names)
    if any(not item.is_file() or item.is_symlink() for item in files):
        raise ValueError("demo6_agent_credentials_not_provisioned")
    private_key = files[2].stat()
    if private_key.st_uid != uid or stat.S_IMODE(private_key.st_mode) & 0o077:
        raise ValueError("demo6_client_key_permissions_invalid")
    repo = SQLiteAccessRepository(REPOSITORY_PATH)
    agent = SftpHTTPSAgent({SERVER_ID: AGENT_ENDPOINT},
        ca_file=str(files[0]), certificate=str(files[1]), private_key=str(files[2]),
        timeout_seconds=5)
    return {"repository": repo, "agent": agent,
            "hosting_resolver": Demo6HostingResolver(account_id, host_key_fingerprint),
            "clock": None}
