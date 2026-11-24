#!/usr/bin/env python3
"""Interactively provision the existing Core sender; never sends a message."""
from __future__ import annotations

import getpass
import os
from pathlib import Path
import smtplib
import ssl
import subprocess
import sys
import tempfile
import warnings


SMTP_HOST = "smtp.47flare.com"
SMTP_PORT = 465
SUPPORT_ADDRESS = "support@47flare.com"
ENV_DIR = Path("/etc/47flare-core-standalone")
ENV_FILE = ENV_DIR / "mail.env"
DROPIN_DIR = Path("/etc/systemd/system/47flare-core-standalone.service.d")
DROPIN_FILE = DROPIN_DIR / "zzzzzzz-atlas-smtp-env.conf"


def _authenticate(password, smtp_factory=None):
    client = None
    try:
        factory = smtp_factory or smtplib.SMTP_SSL
        client = factory(SMTP_HOST, SMTP_PORT, timeout=12,
                         context=ssl.create_default_context())
        client.ehlo()
        client.login(SUPPORT_ADDRESS, password)
        return "authenticated"
    except smtplib.SMTPAuthenticationError:
        return "rejected"
    except (smtplib.SMTPException, OSError, TimeoutError, ssl.SSLError):
        return "unavailable"
    except Exception:
        return "unavailable"
    finally:
        if client is not None:
            try:
                client.close()
            except Exception:
                pass


def _environment_payload(password):
    if not password or any(ord(char) < 32 or ord(char) == 127 for char in password):
        raise ValueError("password_invalid")
    quoted = password.replace("\\", "\\\\").replace('"', '\\"')
    return (f'FLAREBO_SMTP_USERNAME="{SUPPORT_ADDRESS}"\n'
            f'FLAREBO_SMTP_PASSWORD="{quoted}"\n')


def _require_private_directory(path, *, create=False, private=True):
    if path.is_symlink():
        raise ValueError("directory_symlink")
    if not path.exists():
        if not create:
            raise ValueError("directory_missing")
        path.mkdir(mode=0o700)
    stat = path.stat()
    if not path.is_dir() or stat.st_uid != 0 or (private and (stat.st_mode & 0o077)):
        raise ValueError("directory_not_private")


def _write_new_file(path, content, mode):
    fd, temporary = tempfile.mkstemp(prefix="." + path.name + ".", dir=path.parent)
    try:
        with os.fdopen(fd, "w", encoding="utf-8", newline="\n") as stream:
            stream.write(content)
            stream.flush()
            os.fsync(stream.fileno())
        os.chown(temporary, 0, 0)
        os.chmod(temporary, mode)
        os.link(temporary, path)
        os.unlink(temporary)
    except Exception:
        try:
            os.unlink(temporary)
        except OSError:
            pass
        raise


def _install(password):
    created = []
    try:
        _require_private_directory(ENV_DIR, create=True)
        _require_private_directory(DROPIN_DIR, private=False)
        if ENV_FILE.exists() or ENV_FILE.is_symlink() or DROPIN_FILE.exists() or DROPIN_FILE.is_symlink():
            raise ValueError("config_already_exists")
        _write_new_file(ENV_FILE, _environment_payload(password), 0o600)
        created.append(ENV_FILE)
        _write_new_file(DROPIN_FILE,
                        f"[Service]\nEnvironmentFile={ENV_FILE}\n", 0o644)
        created.append(DROPIN_FILE)
        subprocess.run(["systemctl", "daemon-reload"], check=True,
                       stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
        return True
    except Exception:
        for path in reversed(created):
            try:
                path.unlink()
            except OSError:
                pass
        return False


def main():
    if os.name != "posix" or not hasattr(os, "geteuid") or os.geteuid() != 0:
        print("SMTP provisioning requires an interactive root session on the standalone CT.")
        return 2
    try:
        _require_private_directory(DROPIN_DIR, private=False)
        if ENV_FILE.exists() or ENV_FILE.is_symlink() or DROPIN_FILE.exists() or DROPIN_FILE.is_symlink():
            print("SMTP provisioning refused: a configuration file already exists; no file changed.")
            return 2
    except Exception:
        print("SMTP provisioning refused: the expected private Core configuration paths are unavailable.")
        return 2
    if not sys.stdin.isatty() or not sys.stdout.isatty():
        print("SMTP provisioning requires a private interactive terminal; no input was read.")
        return 2
    try:
        with warnings.catch_warnings():
            warnings.simplefilter("error", getpass.GetPassWarning)
            password = getpass.getpass("Password for support@47flare.com (not echoed): ")
    except (getpass.GetPassWarning, EOFError):
        print("SMTP provisioning stopped: hidden password input is unavailable.")
        return 2
    if not password or any(ord(char) < 32 or ord(char) == 127 for char in password):
        print("SMTP provisioning stopped: the supplied value is empty or unsupported.")
        return 2

    authentication = _authenticate(password)
    if authentication != "authenticated":
        password = ""
        if authentication == "rejected":
            print("SMTP_AUTH=rejected; no message sent; no configuration written.")
        else:
            print("SMTP_AUTH=unavailable; no message sent; no configuration written.")
        return 1

    installed = _install(password)
    password = ""
    if not installed:
        print("SMTP_AUTH=authenticated; configuration write failed; no message sent; inspect paths before retrying.")
        return 1
    print("SMTP_AUTH=authenticated; MESSAGE_SENT=no; CONFIG=installed; SERVICE_RESTARTED=no.")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
