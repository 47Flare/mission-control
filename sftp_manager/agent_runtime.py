"""Configuration and CLI for the Linux-only remote SFTP agent."""
from __future__ import annotations

import argparse
import ipaddress
import json
import os
from pathlib import Path
import stat
import sys

from .agent import (AuthorizedKeyFiles, HostingProfile, OpenSSHPolicyProbe,
                    SftpAgentHTTPServer, SftpLinuxAgent)


def _read_config(path):
    source = Path(path)
    if not source.is_absolute() or source.is_symlink() or not source.is_file():
        raise ValueError("agent_config_path_invalid")
    if os.name != "nt":
        metadata = source.stat()
        if (metadata.st_uid not in (0, os.geteuid())
                or stat.S_IMODE(metadata.st_mode) & 0o027):
            raise ValueError("agent_config_permissions_invalid")
    value = json.loads(source.read_text(encoding="utf-8"))
    if not isinstance(value, dict):
        raise ValueError("agent_config_invalid")
    return value


def _build(config):
    import grp
    hostings = {}
    for ref, raw in config.get("hostings", {}).items():
        if not isinstance(raw, dict) or set(raw) != {
                "hosting_id", "jail_root", "site_group", "slots"}:
            raise ValueError("hosting_inventory_invalid")
        slots = raw["slots"]
        if not isinstance(slots, list):
            raise ValueError("hosting_slots_invalid")
        hostings[ref] = HostingProfile(raw["hosting_id"], raw["jail_root"],
                                       raw["site_group"], tuple(slots))
    paths = config.get("paths")
    tls = config.get("tls")
    listener = config.get("listener")
    if (not isinstance(config, dict) or set(config) != {
                "server_id", "paths", "tls", "listener", "hostings"}
            or not isinstance(paths, dict) or set(paths) != {"state_db", "authorized_keys_dir",
                "sshd_config", "authorized_keys_command", "authorized_keys_user"}
            or not isinstance(tls, dict) or set(tls) != {
                "certificate", "private_key", "client_ca", "client_fingerprints"}
            or not isinstance(listener, dict) or set(listener) != {"host", "port"}):
        raise ValueError("agent_config_invalid")
    if type(listener["port"]) is not int or not 1024 <= listener["port"] <= 65535:
        raise ValueError("agent_listener_port_invalid")
    address = ipaddress.ip_address(listener["host"])
    if address.is_unspecified or address.is_multicast:
        raise ValueError("agent_listener_address_must_be_specific")
    if os.name == "nt":
        raise ValueError("linux_agent_requires_linux")
    key_files = AuthorizedKeyFiles(paths["authorized_keys_dir"])
    reader_group = grp.getgrnam(paths["authorized_keys_user"])
    directory_stat = Path(paths["authorized_keys_dir"]).stat()
    if (directory_stat.st_gid != reader_group.gr_gid
            or directory_stat.st_mode & 0o050 != 0o050
            or reader_group.gr_gid not in os.getgroups()
            and reader_group.gr_gid != os.getegid()):
        raise ValueError("authorized_keys_reader_group_invalid")
    demo6_profile = hostings.get("demo6-dev")
    verified_policy_file = None
    if (config.get("server_id") == "sharedhost-demo6-dev"
            and paths["sshd_config"] == "/etc/ssh/sshd_config_sftp_demo6"
            and len(hostings) == 1 and demo6_profile is not None
            and demo6_profile.hosting_id == "demo6"
            and demo6_profile.slots == ("sftp_demo6e2e",)):
        # LXC's systemd manager inherits NoNewPrivs=1, so sudo cannot cross
        # the UID boundary from this unprivileged service. The dedicated sshd
        # unit writes a root-owned `sshd -T` snapshot before starting; its
        # config digest makes stale snapshots fail closed after any edit.
        verified_policy_file = "/run/sshd/47flare-sftp-demo6-policy.txt"
    policy_probe = OpenSSHPolicyProbe(paths["sshd_config"],
        authorized_keys_command=paths["authorized_keys_command"],
        key_directory=paths["authorized_keys_dir"],
        authorized_keys_user=paths["authorized_keys_user"],
        verified_output_file=verified_policy_file)
    agent = SftpLinuxAgent(config.get("server_id"), paths["state_db"], key_files,
        hostings, policy_probe=policy_probe,
        require_unprivileged=True)
    return agent, tls, listener


def main(argv=None):
    parser = argparse.ArgumentParser(prog="47flare-sftp-agent")
    parser.add_argument("action", choices=("init", "serve"))
    parser.add_argument("--config", required=True)
    args = parser.parse_args(argv)
    try:
        if os.name == "nt":
            raise ValueError("linux_agent_requires_linux")
        if os.geteuid() == 0:
            raise ValueError("agent_must_not_run_as_root")
        config = _read_config(args.config)
        agent, tls, listener = _build(config)
        if args.action == "init":
            agent.initialize_schema()
            return 0
        if not agent.path.is_file():
            raise ValueError("agent_state_not_initialized")
        server = SftpAgentHTTPServer((listener["host"], listener["port"]), agent,
            certificate=tls["certificate"], private_key=tls["private_key"],
            client_ca=tls["client_ca"],
            allowed_client_fingerprints=tls["client_fingerprints"])
        try:
            server.serve_forever(poll_interval=0.5)
        finally:
            server.server_close()
        return 0
    except (OSError, ValueError, KeyError, TypeError):
        sys.stderr.write("47flare-sftp-agent: configuration or startup failed\n")
        return 2


if __name__ == "__main__":
    raise SystemExit(main())
