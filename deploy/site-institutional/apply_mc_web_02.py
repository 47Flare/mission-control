#!/usr/bin/env python3
"""Apply the MC-WEB-02 navigation-only update to the institutional site."""

from __future__ import annotations

import argparse
import hashlib
import json
import os
import shutil
import stat
import tempfile
from datetime import datetime, timezone
from pathlib import Path


def atomic_write(path: Path, data: bytes, mode: int, uid: int, gid: int) -> None:
    fd, temp_name = tempfile.mkstemp(prefix=f".{path.name}.mc-web-02-", dir=path.parent)
    temp_path = Path(temp_name)
    try:
        with os.fdopen(fd, "wb") as stream:
            stream.write(data)
            stream.flush()
            os.fsync(stream.fileno())
        os.chmod(temp_path, mode)
        os.chown(temp_path, uid, gid)
        os.replace(temp_path, path)
    finally:
        temp_path.unlink(missing_ok=True)


def transform(relative: str, original: str) -> str:
    if relative == "partials/bottom_nav.php":
        start_marker = "    <?php if ($isLoggedIn): ?>\n"
        end_marker = "    <?php endif; ?>"
        if original.count(start_marker) != 1:
            raise ValueError("Expected the known session-dependent login navigation block once")
        start = original.index(start_marker)
        end = original.index(end_marker, start) + len(end_marker)
        old = original[start:end]
        icon = old[old.index('        <span class="ic"'):old.rindex("      </a>")]
        new = (
            '    <a class="nav-btn" id="openPortal" '
            'href="https://mc.47flare.com/dashboard/" '
            'aria-label="Mission Control" title="Mission Control">\n'
            f"{icon}"
            "      </a>"
        )
        return original[:start] + new + original[end:]

    if relative == "partials/shell_bottom.php":
        include = '    <?php include __DIR__ . "/portal_modal.php"; ?>\n'
        if original.count(include) != 1:
            raise ValueError("Expected the legacy portal modal include once")
        return original.replace(include, "", 1)

    if relative == "assets/js/app.js":
        start_marker = "function openPortal() {\n"
        end_marker = "// ====== Init ======\n"
        if original.count(start_marker) != 1 or original.count(end_marker) != 1:
            raise ValueError("Expected the known portal modal handlers once")
        start = original.index(start_marker)
        end = original.index(end_marker, start)
        updated = original[:start] + original[end:]
        listeners = (
            "  // Portal\n"
            '  $("openPortal")?.addEventListener("click", openPortal);\n'
            '  $("closePortal")?.addEventListener("click", closePortal);\n'
            '  $("portalModal")?.addEventListener("click", (e) => { if (e.target === $("portalModal")) closePortal(); });\n'
            "\n"
        )
        if updated.count(listeners) != 1:
            raise ValueError("Expected the legacy portal modal listeners once")
        return updated.replace(listeners, "", 1)

    raise ValueError(f"Unexpected target: {relative}")


def apply(root: Path, backup_parent: Path) -> Path:
    if os.geteuid() != 0:
        raise PermissionError("Run as root on the authorized web container")

    targets = (
        "partials/bottom_nav.php",
        "partials/shell_bottom.php",
        "assets/js/app.js",
    )
    root = root.resolve(strict=True)
    sources = {name: (root / name).resolve(strict=True) for name in targets}
    if any(root not in source.parents for source in sources.values()):
        raise ValueError("Resolved target escapes the supplied site root")

    originals = {name: sources[name].read_bytes() for name in targets}
    updated = {
        name: transform(name, originals[name].decode("utf-8")).encode("utf-8")
        for name in targets
    }
    if updated == originals:
        raise ValueError("No changes required or a target is already modified")

    stamp = datetime.now(timezone.utc).strftime("%Y%m%dT%H%M%SZ")
    backup = backup_parent / f"mc-web-02-{stamp}"
    backup.mkdir(mode=0o700, parents=True, exist_ok=False)
    metadata: dict[str, dict[str, int]] = {}
    for name in targets:
        source = sources[name]
        file_stat = source.stat()
        destination = backup / name
        destination.parent.mkdir(mode=0o700, parents=True, exist_ok=True)
        shutil.copy2(source, destination)
        metadata[name] = {
            "mode": stat.S_IMODE(file_stat.st_mode),
            "uid": file_stat.st_uid,
            "gid": file_stat.st_gid,
        }
    (backup / "metadata.json").write_text(json.dumps(metadata, indent=2) + "\n", encoding="utf-8")
    os.chmod(backup / "metadata.json", 0o600)

    changed: list[str] = []
    try:
        for name in targets:
            file_stat = sources[name].stat()
            atomic_write(
                sources[name], updated[name], stat.S_IMODE(file_stat.st_mode),
                file_stat.st_uid, file_stat.st_gid,
            )
            changed.append(name)
    except Exception:
        metadata = json.loads((backup / "metadata.json").read_text(encoding="utf-8"))
        for name in reversed(changed):
            info = metadata[name]
            atomic_write(
                sources[name], (backup / name).read_bytes(),
                info["mode"], info["uid"], info["gid"],
            )
        raise

    print(f"backup={backup}")
    for name in targets:
        digest = hashlib.sha256(updated[name]).hexdigest()
        print(f"sha256 {digest}  {name}")
    return backup


def main() -> None:
    parser = argparse.ArgumentParser()
    parser.add_argument("--root", type=Path, default=Path("/var/www/47flare/public"))
    parser.add_argument("--backup-parent", type=Path, default=Path("/root"))
    args = parser.parse_args()
    apply(args.root, args.backup_parent)


if __name__ == "__main__":
    main()
