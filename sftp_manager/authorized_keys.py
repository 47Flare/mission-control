"""OpenSSH AuthorizedKeysCommand helper; prints one restricted public key."""
from __future__ import annotations

import os
from pathlib import Path
import re
import stat
import sys

from .keys import validate_ed25519_public_key


_USERNAME = re.compile(r"(?:sftp_[a-z0-9]{8,27}|demo_demo6)\Z")
_KEY = re.compile(r"restrict ssh-ed25519 [A-Za-z0-9+/]+={0,2} sftp-access-(?:sftp_[a-z0-9]{8,27}|demo_demo6)\Z")


def authorized_keys_main(argv=None):
    args = list(sys.argv[1:] if argv is None else argv)
    if len(args) != 2:
        return 2
    directory, username = args
    if not os.path.isabs(directory) or not _USERNAME.fullmatch(username):
        return 2
    root = Path(directory)
    if root.is_symlink() or not root.is_dir():
        return 2
    if os.name != "nt":
        root_metadata = root.stat()
        if (stat.S_IMODE(root_metadata.st_mode) & 0o027
                or not stat.S_IMODE(root_metadata.st_mode) & stat.S_IXGRP):
            return 2
    path = root / username
    try:
        if os.name == "nt":
            if path.is_symlink():
                return 2
            metadata = path.stat()
            with open(path, "r", encoding="ascii") as handle:
                lines = handle.read(4096).splitlines()
        else:
            root_fd = os.open(root, os.O_RDONLY | getattr(os, "O_DIRECTORY", 0)
                              | getattr(os, "O_NOFOLLOW", 0))
            try:
                metadata = os.stat(username, dir_fd=root_fd, follow_symlinks=False)
                if not stat.S_ISREG(metadata.st_mode) or metadata.st_nlink != 1:
                    return 2
                if (metadata.st_uid != root_metadata.st_uid
                        or metadata.st_gid != root_metadata.st_gid
                        or stat.S_IMODE(metadata.st_mode) & 0o027
                        or not stat.S_IMODE(metadata.st_mode) & stat.S_IRGRP):
                    return 2
                fd = os.open(username, os.O_RDONLY | getattr(os, "O_NOFOLLOW", 0),
                             dir_fd=root_fd)
                try:
                    with os.fdopen(fd, "r", encoding="ascii", closefd=False) as handle:
                        lines = handle.read(4096).splitlines()
                finally:
                    os.close(fd)
            finally:
                os.close(root_fd)
    except (OSError, UnicodeError, ValueError):
        return 1
    if len(lines) != 1 or not _KEY.fullmatch(lines[0]):
        return 1
    expected_comment = "sftp-access-" + username
    if not lines[0].endswith(expected_comment):
        return 1
    fields = lines[0].split()
    try:
        validate_ed25519_public_key(" ".join(fields[1:3]))
    except ValueError:
        return 1
    sys.stdout.write(lines[0] + "\n")
    return 0


if __name__ == "__main__":
    raise SystemExit(authorized_keys_main())
