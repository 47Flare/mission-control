"""Compare two wheel payloads without executing or extracting either archive.

Wheel ZIP timestamps and the generated RECORD/WHEEL files can differ between
builds. Every other member, including plugin code, manifests, templates and
entry points, must be byte-identical for a source provenance check.
"""
from __future__ import annotations

import argparse
import hashlib
import stat
import sys
import zipfile
from pathlib import PurePosixPath


def payload(path: str) -> dict[str, str]:
    result: dict[str, str] = {}
    with zipfile.ZipFile(path) as archive:
        for item in archive.infolist():
            name = item.filename
            parts = PurePosixPath(name).parts
            if (name in result or not parts or name.startswith("/") or "\\" in name
                    or any(part in {"", ".", ".."} for part in parts)
                    or stat.S_ISLNK(item.external_attr >> 16)):
                raise ValueError("wheel_member_invalid")
            if item.is_dir():
                continue
            if parts[-1] in {"RECORD", "WHEEL"} and parts[0].endswith(".dist-info"):
                continue
            result[name] = hashlib.sha256(archive.read(item)).hexdigest()
    return result


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("source_build")
    parser.add_argument("approved_wheel")
    args = parser.parse_args()
    try:
        left = payload(args.source_build)
        right = payload(args.approved_wheel)
    except (OSError, ValueError, zipfile.BadZipFile, RuntimeError):
        print("WHEEL_INVALID")
        return 2
    if left != right:
        missing = sorted(left.keys() - right.keys())
        added = sorted(right.keys() - left.keys())
        changed = sorted(name for name in left.keys() & right.keys() if left[name] != right[name])
        print(f"PAYLOAD_MISMATCH missing={missing} added={added} changed={changed}")
        return 1
    print(f"PAYLOAD_IDENTICAL members={len(left)}")
    return 0


if __name__ == "__main__":
    sys.exit(main())
