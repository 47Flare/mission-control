#!/usr/bin/env python3
"""Bounded Linux wheel/install verification for the reusable Actions workflow."""
from __future__ import annotations

import argparse
import base64
import csv
import hashlib
import io
import json
import os
from pathlib import Path, PurePosixPath
import stat
import subprocess
import sys
import venv
import zipfile


def fail(code: str) -> None:
    raise SystemExit(code)


def digest_bytes(data: bytes) -> str:
    return hashlib.sha256(data).hexdigest()


def safe_member(value: str) -> str:
    path = PurePosixPath(value)
    if (not value or path.is_absolute() or "\\" in value
            or any(part in ("", ".", "..") for part in value.split("/"))):
        fail("wheel_member_path_invalid")
    return value


def file_hash(path: Path) -> str:
    h = hashlib.sha256()
    with path.open("rb") as stream:
        for block in iter(lambda: stream.read(1024 * 1024), b""):
            h.update(block)
    return h.hexdigest()


def main() -> int:
    parser = argparse.ArgumentParser()
    parser.add_argument("--wheel", required=True, type=Path)
    parser.add_argument("--expected-wheel-sha256", required=True)
    parser.add_argument("--distribution", required=True)
    parser.add_argument("--version", required=True)
    parser.add_argument("--console-script", action="append", default=[])
    parser.add_argument("--install-root", required=True, type=Path)
    args = parser.parse_args()
    if (len(args.expected_wheel_sha256) != 64
            or any(c not in "0123456789abcdef" for c in args.expected_wheel_sha256)):
        fail("expected_wheel_hash_invalid")
    wheel = args.wheel.resolve(strict=True)
    wheel_sha = file_hash(wheel)
    if wheel_sha != args.expected_wheel_sha256:
        fail("wheel_archive_hash_mismatch")
    try:
        with zipfile.ZipFile(wheel) as archive:
            infos = archive.infolist()
            if not infos or len(infos) > 5000:
                fail("wheel_member_count_invalid")
            if len({info.filename for info in infos}) != len(infos):
                fail("wheel_duplicate_member_rejected")
            wheel_files: dict[str, bytes] = {}
            total_uncompressed = 0
            for info in infos:
                name = safe_member(info.filename.rstrip("/"))
                mode = info.external_attr >> 16
                if stat.S_ISLNK(mode):
                    fail("wheel_symlink_member_rejected")
                if info.is_dir():
                    continue
                if info.file_size > 64 * 1024 * 1024:
                    fail("wheel_member_too_large")
                total_uncompressed += info.file_size
                if total_uncompressed > 256 * 1024 * 1024:
                    fail("wheel_payload_too_large")
                wheel_files[name] = archive.read(info)
    except (OSError, zipfile.BadZipFile, RuntimeError):
        fail("wheel_archive_invalid")
    dist_infos = {name.split("/", 1)[0] for name in wheel_files
                  if name.endswith(".dist-info/METADATA")}
    if len(dist_infos) != 1:
        fail("wheel_dist_info_invalid")
    dist_info = next(iter(dist_infos))
    wheel_record_name = f"{dist_info}/RECORD"
    raw_record = wheel_files.get(wheel_record_name)
    if raw_record is None:
        fail("wheel_record_missing")
    entry_points_raw = wheel_files.get(f"{dist_info}/entry_points.txt", b"")
    try:
        entry_points = __import__("configparser").ConfigParser(interpolation=None)
        if entry_points_raw:
            entry_points.read_string(entry_points_raw.decode("utf-8"))
        actual_scripts = set(entry_points.options("console_scripts")) \
            if entry_points.has_section("console_scripts") else set()
    except Exception:
        fail("wheel_entry_points_invalid")
    if actual_scripts != set(args.console_script):
        fail("wheel_console_script_set_mismatch")
    metadata = wheel_files.get(f"{dist_info}/METADATA", b"").decode("utf-8", "strict")
    metadata_fields = {}
    for line in metadata.splitlines():
        if ": " in line:
            key, value = line.split(": ", 1)
            metadata_fields.setdefault(key, value)
    normalize = lambda value: value.lower().replace("_", "-")
    if (normalize(metadata_fields.get("Name", "")) != normalize(args.distribution)
            or metadata_fields.get("Version") != args.version):
        fail("wheel_distribution_identity_mismatch")
    try:
        record_rows = list(csv.reader(io.StringIO(raw_record.decode("utf-8"))))
    except (UnicodeError, csv.Error):
        fail("wheel_record_invalid")
    wheel_record = {}
    for row in record_rows:
        if len(row) != 3:
            fail("wheel_record_invalid")
        name = safe_member(row[0])
        if name in wheel_record:
            fail("wheel_record_duplicate")
        wheel_record[name] = (row[1], row[2])
    if set(wheel_record) != set(wheel_files):
        fail("wheel_record_members_mismatch")
    payload_rows = []
    for name, content in wheel_files.items():
        if name == wheel_record_name:
            continue
        encoded_hash, encoded_size = wheel_record[name]
        expected_hash = base64.urlsafe_b64encode(hashlib.sha256(content).digest()).decode().rstrip("=")
        if encoded_hash != f"sha256={expected_hash}" or encoded_size != str(len(content)):
            fail("wheel_record_content_mismatch")
        payload_rows.append((name, digest_bytes(content)))
    payload_sha = hashlib.sha256(json.dumps(
        sorted(payload_rows), separators=(",", ":"), ensure_ascii=True).encode("ascii")).hexdigest()

    venv_dir = args.install_root.resolve()
    if venv_dir.exists():
        fail("install_root_must_be_new")
    venv.EnvBuilder(with_pip=True, clear=False).create(venv_dir)
    python = venv_dir / "bin" / "python"
    subprocess.run([str(python), "-m", "pip", "install", "--disable-pip-version-check",
                    "--no-deps", "--no-compile", str(wheel)],
                   check=True, stdout=subprocess.PIPE, stderr=subprocess.PIPE, text=True)
    site_packages = next((venv_dir / "lib").glob("python*/site-packages"), None)
    if site_packages is None:
        fail("installed_site_packages_missing")
    installed_infos = [path for path in site_packages.glob("*.dist-info")
                       if path.name == dist_info]
    if len(installed_infos) != 1:
        fail("installed_dist_info_mismatch")
    installed_info = installed_infos[0]
    installed_record = installed_info / "RECORD"
    try:
        with installed_record.open("r", encoding="utf-8", newline="") as stream:
            installed_rows = list(csv.reader(stream))
    except (OSError, UnicodeError, csv.Error):
        fail("installed_record_unreadable")
    verified = 0
    installed_members = set()
    installed_console_scripts = set()
    seen_record = False
    for row in installed_rows:
        if len(row) != 3:
            fail("installed_record_invalid")
        relative, encoded_hash, encoded_size = row
        if relative.startswith("../../../bin/"):
            script_name = relative.removeprefix("../../../bin/")
            if script_name not in args.console_script:
                fail("installed_record_script_path_invalid")
            installed_console_scripts.add(script_name)
            candidate = venv_dir / "bin" / script_name
        else:
            relative = safe_member(relative)
            candidate = site_packages.joinpath(*relative.split("/"))
            if relative == f"{dist_info}/RECORD":
                if seen_record or encoded_hash or encoded_size:
                    fail("installed_record_self_hash_invalid")
                seen_record = True
                continue
            if relative in {f"{dist_info}/{name}" for name in
                            ("INSTALLER", "REQUESTED", "direct_url.json")}:
                candidate_expected = None
            else:
                candidate_expected = wheel_files.get(relative)
                if candidate_expected is None:
                    fail("installed_member_not_in_wheel")
                installed_members.add(relative)
        resolved = candidate.resolve(strict=True)
        info = candidate.lstat()
        if (stat.S_ISLNK(info.st_mode) or not stat.S_ISREG(info.st_mode)
                or not resolved.is_relative_to(venv_dir)):
            fail("installed_record_path_invalid")
        if not encoded_hash or not encoded_size.isdigit():
            fail("installed_record_hash_missing")
        if info.st_size != int(encoded_size):
            fail("installed_record_size_mismatch")
        if not relative.startswith("../../../bin/") and candidate_expected is not None:
            if candidate.read_bytes() != candidate_expected:
                fail("installed_member_differs_from_wheel")
        actual = base64.urlsafe_b64encode(bytes.fromhex(file_hash(candidate))).decode().rstrip("=")
        if encoded_hash != f"sha256={actual}":
            fail("installed_record_hash_mismatch")
        verified += 1
    if not seen_record or installed_console_scripts != set(args.console_script):
        fail("installed_record_script_entries_mismatch")
    expected_installed = set(wheel_files) - {wheel_record_name}
    expected_installed -= {f"{dist_info}/{name}" for name in
                           ("INSTALLER", "REQUESTED", "direct_url.json")}
    if installed_members != expected_installed:
        fail("installed_payload_members_mismatch")
    scripts_verified = []
    for console_script in args.console_script:
        script = venv_dir / "bin" / console_script
        script_info = script.lstat()
        if (stat.S_ISLNK(script_info.st_mode) or not stat.S_ISREG(script_info.st_mode)
                or not script_info.st_mode & 0o111 or script_info.st_mode & 0o022
                or script_info.st_uid != os.geteuid()
                or not script.resolve(strict=True).is_relative_to(venv_dir)):
            fail("generated_console_script_invalid")
        first_line = script.read_bytes().splitlines()[:1]
        if not first_line or os.fsencode(str(python)) not in first_line[0]:
            fail("generated_console_script_interpreter_mismatch")
        scripts_verified.append(console_script)
    print(json.dumps({
        "status": "linux_build_install_record_verified",
        "wheel_sha256": wheel_sha,
        "payload_sha256": payload_sha,
        "record_files_verified": verified,
        "distribution": args.distribution,
        "version": args.version,
        "generated_console_scripts": scripts_verified,
        "generated_console_scripts_verified": scripts_verified,
        "runner": "ubuntu-24.04-ephemeral",
    }, sort_keys=True))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
