"""Host-owned, offline wheel update for the standalone DEV runtime.

Run only as root inside CT 47000 after the source commit and artifact digest
have been independently approved. It never accepts a shell command or plugin
code path. The web process does not call this module.
"""
from __future__ import annotations

import argparse
import configparser
import contextlib
import fcntl
import hashlib
import importlib.metadata
import json
import os
import shutil
import sqlite3
import ssl
import stat
import subprocess
import sys
import time
import urllib.error
import urllib.request
import zipfile
from email.parser import Parser
from pathlib import Path


ROOT = Path("/opt/47flare-core-standalone")
INSTANCE = ROOT / "instance"
VENV = ROOT / "venv"
STAGING = ROOT / "staging"
EXECUTOR_REVISION = "patricia-association-wheel-allowance-r2"
SERVICES = (
    "47flare-core-standalone.service",
    "47flare-core-plugin-worker.service",
    "47flare-application-gateway-host.service",
)
REQUIRED_HEALTH_SERVICES = SERVICES + ("47flare-application-gateway-proxy.service",)
HEALTH = "https://mc.47flare.com/core/health"
GATEWAY_HEALTH = "https://core.47flare.com/application-gateway/demo/health"
GATEWAY_PROXY_CONFIG = Path("/etc/47flare-application-gateway/application-gateway-proxy.json")
GATEWAY_HOST_PRIVATE_HEALTH = (
    "https://10.50.0.100:18771/application-gateway/v1/authorize")
MAX_WHEEL = 25 * 1024 * 1024
SFTP_030_WHEEL_SHA256 = (
    "7613cec9daae96f9ffa88c36d330e1d70f76d5662ea4884baa37cc04df3cba42"
)
SFTP_030_REQUIRED_PORTS = {
    "sftp-manager", "core.account_context", "core.account_directory",
    "core.service_entitlements",
}
SFTP_030_REQUIRED_RESOURCE_TYPES = {
    "sftp_access", "hosting", "server", "virtual_machine", "container",
}
SFTP_030_REQUIRED_RESOURCE_RELATIONS = {
    "servers-manager.server.hosts_hosting",
    "servers-manager.virtual_machine.hosts_hosting",
    "servers-manager.container.hosts_hosting",
}
BACKUP_MANAGER_133_WHEEL_SHA256 = (
    "42077c252a505728a00898a8dd615afab2dff37dccb112e3204c25b79ac282f9"
)
ACCOUNTING_MANAGER_016_WHEEL_SHA256 = (
    "9d639a11b03b7244c79efbd80f49bf036a6f52732cce38034601d5d7e5d844e4"
)
ACCOUNTING_MANAGER_016_REQUIRED_PORTS = {
    "core.plugin_storage", "core.account_context", "core.platform_context",
    "core.service_entitlements", "core.resource_authorization", "core.events",
}
ACCOUNTING_MANAGER_010_WHEEL_SHA256 = (
    "e07279d3b225bc67a66134e91324e72ef006117cf9924c8bfd99d09d71fd1d4b"
)
ACCOUNTING_MANAGER_010_REQUIRED_PORTS = {
    "core.plugin_storage", "core.account_context", "core.platform_context",
    "core.service_entitlements", "core.resource_authorization", "core.events",
}
ACCOUNTING_MANAGER_010_REQUIRED_RESOURCE_TYPES = {"financial-ledger"}
ACCOUNTING_MANAGER_010_APPROVALS = {
    "accounting-manager.billing.customer-notice": {
        "delivery_guard": "accounting.notice.eligibility",
        "admin_recipients": "none",
        "resource_type": "financial-ledger",
    },
}
PATRICIA_ASSOCIATION_WHEELS = {
    "servers-manager": {
        "previous_version": "1.5.15", "version": "1.5.16",
        "sha256": "561505ea879f18efd9e86d7cc86b21bb7563ca89d83157304fc4c147e3da20c4",
        "action_ids": {"hosting.associate_account", "site.associate_account",
                       "database.associate_account"},
        "permission_additions": {"servers-manager:inventory.associate"},
        "association": ("servers-manager:inventory.associate",
                        "servers-manager.inventory", "resource", "write",
                        "critical", "mcp:admin"),
    },
    "sql-manager": {
        "previous_version": "0.7.24", "version": "0.7.27",
        "sha256": "4d274d0617d7a07724954262ba16a951b5829bbddc0bccc6a2ae15c9cd1e8d86",
        "action_ids": {"database.associate", "database.create", "database.delete",
                       "database.detail", "database.inventory", "database.list",
                       "database.privileges.list", "database.privileges.revoke",
                       "database.privileges.set", "user.delete", "user.list"},
        "permission_additions": set(),
        "association": ("sql-manager:manage", "sql-manager.sql", "resource",
                        "write", "critical", "mcp:admin"),
        "association_id": "database.associate",
    },
    "domain-watcher": {
        "previous_version": "0.2.6", "version": "0.2.8",
        "sha256": "dd20572657daa6cc95c9db0ad25fa9c2cc9ba609a1a60a9503fd7eac8e776674",
        "action_ids": {"domains.list", "domain.get", "domain.associate_account",
                       "monitors.list", "monitor.create"},
        "permission_additions": set(),
        "association": ("domain-watcher:admin", "domain-watcher.domains",
                        "resource", "write", "critical", "mcp:admin"),
        "association_id": "domain.associate_account",
    },
}


def fail(code: str) -> None:
    raise RuntimeError(code)


def run(*argv: str, cwd: Path | None = None) -> str:
    completed = subprocess.run(argv, cwd=cwd, capture_output=True, text=True,
                               timeout=300, check=False)
    if completed.returncode:
        fail("command_failed:" + Path(argv[0]).name)
    return completed.stdout.strip()


def digest(path: Path) -> str:
    h = hashlib.sha256()
    with path.open("rb") as stream:
        for block in iter(lambda: stream.read(1024 * 1024), b""):
            h.update(block)
    return h.hexdigest()


def _approved_sftp_030_contract_update(plugin: str, version: str, sha256: str,
                                       spec: dict, previous: dict,
                                       candidate: dict) -> bool:
    """Allow only the owner-approved SFTP 0.2.6 -> 0.3.0 manifest delta.

    The wheel digest and exact expected manifest are pinned here; host catalog
    scopes must also be present before this compatibility approval is usable.
    All unrelated contract changes remain rejected by the normal preflight.
    """
    if (plugin != "sftp-manager" or version != "0.3.0"
            or sha256 != SFTP_030_WHEEL_SHA256
            or previous.get("name") != "sftp-manager"
            or previous.get("version") != "0.2.6"):
        return False
    expected = json.loads(json.dumps(previous))
    expected["version"] = "0.3.0"
    expected["services"] = list(previous.get("services", ())) + [
        "sftp-manager.access"
    ]
    registry = expected.get("resource_registry")
    if not isinstance(registry, dict) or registry.get("relations") != []:
        return False
    registry["relations"] = [{
        "id": "sftp-manager.access.on_hosting",
        "source_type": "sftp_access",
        "target_type": "hosting",
    }]
    if candidate != expected:
        return False
    return (
        SFTP_030_REQUIRED_PORTS.issubset(set(spec.get("port_keys", ())))
        and SFTP_030_REQUIRED_RESOURCE_TYPES.issubset(
            set(spec.get("resource_read_types", ())))
        and SFTP_030_REQUIRED_RESOURCE_RELATIONS.issubset(
            set(spec.get("resource_read_relations", ())))
    )


def _approved_backup_manager_133_contract_update(
        plugin: str, version: str, sha256: str, spec: dict,
        previous: dict, candidate: dict) -> bool:
    """Approve only Backup Manager 1.3.2 -> 1.3.3's reviewed Registry type.

    The exact wheel digest and manifest delta are pinned. The host catalog must
    independently approve the customer-storage port before this rule can pass.
    """
    if (plugin != "backup-manager" or version != "1.3.3"
            or sha256 != BACKUP_MANAGER_133_WHEEL_SHA256
            or previous.get("name") != "backup-manager"
            or previous.get("version") != "1.3.2"
            or "resource_registry" in previous):
        return False
    expected = json.loads(json.dumps(previous))
    expected["version"] = "1.3.3"
    expected["resource_registry"] = {
        "version": 1,
        "types": [{"id": "backup_archive", "version": "1.0.0",
                   "metadata": {}}],
        "relations": [],
    }
    return (candidate == expected
            and "core.customer_storage" in set(spec.get("port_keys", ())))


def _approved_accounting_manager_016_contract_update(
        plugin: str, version: str, sha256: str, spec: dict,
        previous: dict, candidate: dict) -> bool:
    """Allow only the owner-approved 0.1.4 -> 0.1.6 permission addition.

    The reviewed wheel is pinned. Only payment reporting is added; service,
    Registry, dependencies, configuration and all prior permissions stay put.
    """
    if (plugin != "accounting-manager" or version != "0.1.6"
            or sha256 != ACCOUNTING_MANAGER_016_WHEEL_SHA256
            or previous.get("name") != "accounting-manager"
            or previous.get("version") != "0.1.4"):
        return False
    expected = json.loads(json.dumps(previous))
    expected["version"] = "0.1.6"
    permissions = list(previous.get("permissions", ()))
    if ("accounting:payment_report" in permissions
            or "accounting:reports_read" not in permissions):
        return False
    permissions.insert(permissions.index("accounting:reports_read"),
                       "accounting:payment_report")
    expected["permissions"] = permissions
    expected["features"] = [
        "operational-ledger", "manual-revenue-expenses",
        "partial-payment-allocation", "customer-payment-reports",
        "payment-method-and-reference", "recurring-schedules",
        "management-reports", "host-owned-storage",
    ]
    # 0.1.4 had an empty notification_events declaration. 0.1.6 omits it
    # because reminders remain local drafts until host delivery contracts exist.
    expected.pop("notification_events", None)
    return (candidate == expected
            and ACCOUNTING_MANAGER_016_REQUIRED_PORTS.issubset(
                set(spec.get("port_keys", ()))))


def _approved_accounting_manager_010_notification_update(
        plugin: str, version: str, sha256: str, spec: dict,
        previous: dict, candidate: dict) -> bool:
    """Approve only the 0.1.7 -> 0.1.10 guarded customer in-app notice.

    The exact wheel digest, complete manifest delta, host guard/audience tuple,
    required ports and Registry read scope are pinned. The candidate declares
    no email channel and no administrator audience/event.
    """
    if (plugin != "accounting-manager" or version != "0.1.10"
            or sha256 != ACCOUNTING_MANAGER_010_WHEEL_SHA256
            or previous.get("name") != "accounting-manager"
            or previous.get("version") != "0.1.7"):
        return False
    expected = json.loads(json.dumps(previous))
    expected["version"] = "0.1.10"
    expected["events"] = list(previous.get("events", ())) + [
        "accounting-manager.billing.customer-notice"
    ]
    expected["notification_events"] = [{
        "event": "accounting-manager.billing.customer-notice",
        "permission": "accounting:read",
        "service_key": "accounting-manager.platform-billing",
        "severity": "warning",
        "title": {
            "pt": "Aviso de renovação ou pagamento 47Flare",
            "en": "47Flare renewal or payment reminder",
        },
        "body_fields": ["message", "due_date", "days_delta"],
        "channels": ["in_app"],
        "suppression_field": "notifications_suppressed",
        "resource_field": "resource_id",
        "delivery_guard": "accounting.notice.eligibility",
        "resource_type": "financial-ledger",
        "admin_recipients": "none",
    }]
    return (
        candidate == expected
        and ACCOUNTING_MANAGER_010_REQUIRED_PORTS.issubset(
            set(spec.get("port_keys", ())))
        and ACCOUNTING_MANAGER_010_REQUIRED_RESOURCE_TYPES.issubset(
            set(spec.get("resource_read_types", ())))
        and spec.get("notification_event_approvals") == ACCOUNTING_MANAGER_010_APPROVALS
    )


def _notification_approvals_valid(spec: dict, manifest: dict) -> bool:
    declarations = manifest.get("notification_events", [])
    if not isinstance(declarations, list):
        return False
    required = {}
    for item in declarations:
        if not isinstance(item, dict):
            return False
        if any(key in item for key in ("delivery_guard", "admin_recipients", "resource_type")):
            if not all(key in item for key in ("delivery_guard", "admin_recipients", "resource_type")):
                return False
            required[item.get("event")] = {
                "delivery_guard": item["delivery_guard"],
                "admin_recipients": item["admin_recipients"],
                "resource_type": item["resource_type"],
            }
    approvals = spec.get("notification_event_approvals", {})
    return (isinstance(approvals, dict) and approvals == required
            and (not required or "core.events" in set(spec.get("port_keys", ()))))


def _approved_patricia_association_contract_update(
        plugin: str, version: str, sha256: str, previous: dict,
        candidate: dict) -> bool:
    """Allow only the exact, separately-reviewed Patricia association wheels.

    This approves installation of pinned bytes, not action activation. Core's
    host-owned catalogue and target policies remain the separate activation gate.
    """
    approved = PATRICIA_ASSOCIATION_WHEELS.get(plugin)
    if (approved is None or version != approved["version"]
            or sha256 != approved["sha256"]
            or previous.get("name") != plugin
            or previous.get("version") != approved["previous_version"]
            or candidate.get("name") != plugin
            or candidate.get("version") != version
            or previous.get("assistant_actions", []) not in ([], None)):
        return False
    prior_permissions = previous.get("permissions", ())
    next_permissions = candidate.get("permissions", ())
    if not isinstance(prior_permissions, list) or not isinstance(next_permissions, list):
        return False
    prior_set, next_set = set(prior_permissions), set(next_permissions)
    if (len(prior_set) != len(prior_permissions)
            or len(next_set) != len(next_permissions)
            or next_set - prior_set != approved["permission_additions"]
            or prior_set - next_set):
        return False
    actions = candidate.get("assistant_actions")
    if not isinstance(actions, list) or any(not isinstance(item, dict) for item in actions):
        return False
    expected_ids = approved["action_ids"]
    if ({item.get("id") for item in actions} != expected_ids
            or len(actions) != len(expected_ids)):
        return False
    action_id = approved.get("association_id")
    if action_id is None:
        association = [item for item in actions if item.get("effect") == "write"]
        if len(association) != 3:
            return False
        expected = approved["association"]
        resource_types = {
            "hosting.associate_account": "hosting",
            "site.associate_account": "site",
            "database.associate_account": "database",
        }
        for item in association:
            resource_type = resource_types.get(item.get("id"))
            if (item.get("capability"), item.get("service"), item.get("scope"),
                    item.get("effect"), item.get("risk"), item.get("oauth_scope")) != expected:
                return False
            if (resource_type is None or item.get("resource_type") != resource_type
                    or item.get("version") != "1.0.0"
                    or item.get("capability") not in next_set
                    or item.get("service") not in candidate.get("services", ())
                    or item.get("confirmation_required") is not True
                    or item.get("operation") != "admin"):
                return False
    else:
        association = [item for item in actions if item.get("id") == action_id]
        if len(association) != 1:
            return False
        item = association[0]
        resource_type = "database" if plugin == "sql-manager" else "domain"
        if (item.get("capability"), item.get("service"), item.get("scope"),
                item.get("effect"), item.get("risk"), item.get("oauth_scope")) != approved["association"]:
            return False
        if (item.get("resource_type") != resource_type
                or item.get("version") != "1.0.0"
                or item.get("capability") not in next_set
                or item.get("service") not in candidate.get("services", ())
                or item.get("confirmation_required") is not True
                or item.get("operation") != "admin"):
            return False
    allowed_fields = {"version", "assistant_actions", "permissions"}
    return all(previous.get(key) == candidate.get(key)
               for key in (set(previous) | set(candidate)) - allowed_fields)


def wheel_preflight(wheel: Path, *, plugin: str, version: str, sha256: str) -> str:
    if (wheel.parent != STAGING or wheel.is_symlink() or not wheel.is_file()
            or wheel.stat().st_size > MAX_WHEEL or digest(wheel) != sha256):
        fail("wheel_not_approved_or_invalid")
    if wheel.stat().st_uid != 0 or wheel.stat().st_mode & 0o022:
        fail("wheel_permissions_invalid")
    catalog_path = INSTANCE / "plugins.json"
    catalog = json.loads(catalog_path.read_text(encoding="utf-8"))
    specs = [item for item in catalog["plugins"] if item["name"] == plugin]
    if not specs:
        # Some first-party distributions are approved in Core's fixed catalogue.
        # Read that host-owned tuple without importing plugin code.
        sys.path.insert(0, str(ROOT / "current" / "app"))
        from core.plugin_sources import _CATALOG
        specs = [{"name": row[0], "distribution_name": row[1],
                  "manifest_path": row[2], "entry_point_name": row[4],
                  "entry_point_value": row[5]}
                 for row in _CATALOG if row[0] == plugin]
    if len(specs) != 1:
        fail("plugin_not_in_host_catalog")
    spec = specs[0]
    with zipfile.ZipFile(wheel) as archive:
        members = archive.infolist()
        names = [member.filename for member in members]
        if len(names) != len(set(names)) or any(
            name.startswith("/") or ".." in Path(name).parts or "\\" in name
            for name in names
        ) or len(members) > 10000 or sum(member.file_size for member in members) > 100 * 1024 * 1024 or any(
            member.file_size > 20 * 1024 * 1024 or stat.S_ISLNK(member.external_attr >> 16)
            for member in members
        ):
            fail("wheel_member_invalid")
        manifest = json.loads(archive.read(spec["manifest_path"]))
        metadata_files = [name for name in names if name.endswith(".dist-info/METADATA")]
        entry_files = [name for name in names if name.endswith(".dist-info/entry_points.txt")]
        if len(metadata_files) != 1 or len(entry_files) != 1:
            fail("wheel_metadata_ambiguous")
        metadata = Parser().parsestr(archive.read(metadata_files[0]).decode())
        entries = configparser.ConfigParser(interpolation=None)
        entries.read_string(archive.read(entry_files[0]).decode())
    if (manifest.get("name") != plugin or manifest.get("version") != version
            or manifest.get("entrypoint") != spec["entry_point_value"]
            or manifest.get("api_min") != "1.1.0"
            or manifest.get("api_max") != "1.1.0"
            or metadata.get("Name", "").lower().replace("_", "-")
            != spec["distribution_name"].lower().replace("_", "-")
            or metadata.get("Version") != version
            or entries.get("47flare.core.plugins", spec["entry_point_name"], fallback=None)
            != spec["entry_point_value"]):
        fail("wheel_manifest_or_catalog_mismatch")
    installed = importlib.metadata.distribution(spec["distribution_name"])
    previous_manifest = json.loads(installed.locate_file(spec["manifest_path"]).read_text(encoding="utf-8"))
    if not _notification_approvals_valid(spec, manifest):
        fail("notification_policy_requires_host_approval")
    contract_fields = ("permissions", "services", "resource_registry", "dependencies",
                       "configuration", "configuration_schema", "entrypoint", "api_min", "api_max",
                       "assistant_actions")
    contract_changed = any(
        previous_manifest.get(field) != manifest.get(field)
        for field in contract_fields)
    approved_accounting_016 = _approved_accounting_manager_016_contract_update(
        plugin, version, sha256, spec, previous_manifest, manifest)
    approved_accounting_010 = _approved_accounting_manager_010_notification_update(
        plugin, version, sha256, spec, previous_manifest, manifest)
    notification_contract_changed = (
        previous_manifest.get("events") != manifest.get("events")
        or previous_manifest.get("notification_events") != manifest.get("notification_events"))
    if (notification_contract_changed
            and not (approved_accounting_016 or approved_accounting_010)):
        fail("notification_contract_change_requires_host_approval")
    approved_contract_update = (
        _approved_sftp_030_contract_update(
            plugin, version, sha256, spec, previous_manifest, manifest)
        or _approved_backup_manager_133_contract_update(
            plugin, version, sha256, spec, previous_manifest, manifest)
        or approved_accounting_016 or approved_accounting_010
        or _approved_patricia_association_contract_update(
            plugin, version, sha256, previous_manifest, manifest)
    )
    if contract_changed and not approved_contract_update:
        fail("wheel_contract_change_requires_host_approval")
    if (installed.requires or []) != (metadata.get_all("Requires-Dist") or []):
        fail("wheel_dependency_change_requires_host_approval")
    return spec["distribution_name"]


def sqlite_backups(destination: Path) -> int:
    count = 0
    for source in INSTANCE.rglob("*"):
        if source.suffix not in {".sqlite", ".sqlite3"}:
            continue
        if source.is_symlink() or not source.is_file():
            fail("sqlite_source_invalid")
        target = destination / source.relative_to(INSTANCE)
        target.parent.mkdir(parents=True, exist_ok=True)
        with sqlite3.connect(f"file:{source}?mode=ro", uri=True) as src:
            with sqlite3.connect(target) as dst:
                src.backup(dst)
                if dst.execute("PRAGMA integrity_check").fetchone()[0] != "ok":
                    fail("sqlite_backup_integrity_failed")
        count += 1
    if count < 1:
        fail("sqlite_backup_empty")
    return count


def healthy() -> bool:
    for service in REQUIRED_HEALTH_SERVICES:
        if subprocess.run(("systemctl", "is-active", "--quiet", service),
                          timeout=10).returncode:
            return False
    heartbeat = INSTANCE / "plugin-events.sqlite3"
    try:
        with sqlite3.connect(f"file:{heartbeat.as_posix()}?mode=ro", uri=True, timeout=5) as db:
            row = db.execute(
                "SELECT value,changed_at FROM core_notification_config WHERE key='worker_state'"
            ).fetchone()
        if not row or row[0] != "ok" or float(row[1]) < time.time() - 300:
            return False
    except (sqlite3.Error, TypeError, ValueError, OSError):
        return False
    if not gateway_host_healthy():
        return False
    for url in (HEALTH, GATEWAY_HEALTH):
        try:
            with urllib.request.urlopen(url, timeout=8) as response:
                if response.status != 200:
                    return False
        except (OSError, urllib.error.URLError):
            return False
    return True


def gateway_host_healthy() -> bool:
    """Probe the private Host API directly over its configured mTLS identity.

    The empty JSON object is intentionally invalid. HTTP 400 is expected only
    after the Host accepts the client certificate and reaches its authorize
    route; no authorization, handoff, or state change is requested.
    """
    try:
        document = json.loads(GATEWAY_PROXY_CONFIG.read_text(encoding="utf-8"))
        certificate, private_key, host_ca = (
            document["certificate"], document["private_key"], document["host_ca"])
        if not all(isinstance(value, str) and value.startswith("/")
                   for value in (certificate, private_key, host_ca)):
            return False
        context = ssl.create_default_context(cafile=host_ca)
        context.load_cert_chain(certfile=certificate, keyfile=private_key)
        request = urllib.request.Request(
            GATEWAY_HOST_PRIVATE_HEALTH, data=b"{}", method="POST",
            headers={"Content-Type": "application/json", "Accept": "application/json"})
        try:
            with urllib.request.urlopen(request, context=context, timeout=5) as response:
                return response.status == 400
        except urllib.error.HTTPError as response:
            return response.code == 400
    except (OSError, UnicodeError, ValueError, KeyError, TypeError,
            ssl.SSLError, urllib.error.URLError):
        return False


def wait_healthy() -> bool:
    for _ in range(24):
        if healthy():
            return True
        time.sleep(2)
    return False


@contextlib.contextmanager
def lock(path: Path, *, create: bool = True):
    flags = os.O_RDWR | os.O_CLOEXEC | os.O_NOFOLLOW
    if create:
        flags |= os.O_CREAT
    fd = os.open(path, flags, 0o600)
    try:
        info = os.fstat(fd)
        if not stat.S_ISREG(info.st_mode) or info.st_mode & 0o077:
            fail("lock_permissions_invalid")
        fcntl.flock(fd, fcntl.LOCK_EX | fcntl.LOCK_NB)
        yield
    finally:
        fcntl.flock(fd, fcntl.LOCK_UN)
        os.close(fd)


def main() -> int:
    parser = argparse.ArgumentParser()
    parser.add_argument("--plugin")
    parser.add_argument("--version")
    parser.add_argument("--sha256")
    parser.add_argument("--wheel")
    parser.add_argument("--predecessor")
    parser.add_argument("--check-only", action="store_true")
    parser.add_argument("--health-only", action="store_true")
    args = parser.parse_args()
    if os.geteuid() != 0 or not all(path.is_dir() for path in (ROOT, INSTANCE, VENV, STAGING)):
        fail("host_environment_invalid")
    if args.health_only:
        if not gateway_host_healthy():
            fail("gateway_host_unhealthy")
        print("GATEWAY_HOST_MTLS_HEALTH 400_EXPECTED")
        return 0
    if not all((args.plugin, args.version, args.sha256, args.wheel, args.predecessor)):
        parser.error("plugin deployment arguments are required")
    if not (len(args.sha256) == 64 and all(c in "0123456789abcdef" for c in args.sha256)):
        fail("sha256_invalid")
    wheel = Path(args.wheel)
    if not wheel.is_absolute():
        fail("wheel_path_invalid")
    with lock(Path("/run/lock/47flare-plugin-deploy.lock")):
        distribution = wheel_preflight(wheel, plugin=args.plugin, version=args.version,
                                       sha256=args.sha256)
        current_release = (ROOT / "current").resolve(strict=True)
        installed = run(str(VENV / "bin/python"), "-c",
                        "import importlib.metadata as m,sys;print(m.version(sys.argv[1]))",
                        distribution)
        if installed != args.predecessor or not healthy():
            fail("predecessor_or_health_changed")
        if args.check_only:
            print(json.dumps({"status": "preflight_ok", "plugin": args.plugin,
                              "version": args.version, "predecessor": installed,
                              "sha256": args.sha256}))
            return 0
        stamp = time.strftime("%Y%m%dT%H%M%SZ", time.gmtime())
        backup = ROOT / "backups" / f"plugin-{args.plugin}-{stamp}"
        backup.mkdir(mode=0o700)
        db_count = sqlite_backups(backup / "sqlite")
        candidate = ROOT / f".venv-candidate-{args.plugin}-{stamp}"
        old = backup / "venv-previous"
        shutil.copytree(VENV, candidate, symlinks=True)
        run(str(candidate / "bin/python"), "-m", "pip", "--isolated", "install",
            "--no-index", "--no-deps", "--no-compile", "--upgrade", str(wheel))
        run(str(candidate / "bin/python"), "-m", "pip", "--isolated", "check")
        if run(str(candidate / "bin/python"), "-c",
               "import importlib.metadata as m,sys;print(m.version(sys.argv[1]))",
               distribution) != args.version:
            fail("candidate_version_invalid")
        if (ROOT / "current").resolve(strict=True) != current_release or not healthy():
            fail("concurrent_runtime_change")
        for service in reversed(SERVICES):
            run("systemctl", "stop", service)
        try:
            # Services have stopped, so web/worker cannot race the venv swap.
            with lock(INSTANCE / "plugin-operations.lock", create=False):
                os.replace(VENV, old)
                os.replace(candidate, VENV)
            for service in SERVICES:
                run("systemctl", "start", service)
            if not wait_healthy():
                fail("postdeploy_health_failed")
            if run(str(VENV / "bin/python"), "-c",
                   "import importlib.metadata as m,sys;print(m.version(sys.argv[1]))",
                   distribution) != args.version:
                fail("postdeploy_version_invalid")
        except BaseException:
            for service in reversed(SERVICES):
                subprocess.run(("systemctl", "stop", service), timeout=30)
            with lock(INSTANCE / "plugin-operations.lock", create=False):
                failed = backup / "venv-failed"
                if VENV.exists():
                    os.replace(VENV, failed)
                os.replace(old, VENV)
            for service in SERVICES:
                subprocess.run(("systemctl", "start", service), timeout=30)
            print(json.dumps({"status": "rolled_back", "backup": str(backup),
                              "health": wait_healthy()}))
            raise
        print(json.dumps({"status": "installed", "plugin": args.plugin,
                          "version": args.version, "sha256": args.sha256,
                          "backup": str(backup), "sqlite_backups": db_count,
                          "rollback_venv": str(old), "health": True}))
    return 0


if __name__ == "__main__":
    sys.exit(main())
