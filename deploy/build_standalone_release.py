"""Build the standalone Core archive without the legacy Maily source package.

The legacy BO keeps the tracked top-level ``maily`` package. The modular
standalone must load that namespace only from an approved verified wheel.
"""
from __future__ import annotations

import argparse
from pathlib import Path
import subprocess

_LEGACY_PLUGIN_ROOTS = ("maily", "ticker_gateway")


def repository_root() -> Path:
    return Path(__file__).resolve().parents[1]


def _git(root: Path, *args: str) -> bytes:
    return subprocess.run(
        ["git", "-C", str(root), *args], check=True,
        stdout=subprocess.PIPE, stderr=subprocess.PIPE,
    ).stdout


def build_archive(commit: str, output: Path, *, root: Path | None = None) -> Path:
    """Create an app-prefixed tar from a commit, excluding legacy plugin roots."""
    root = (root or repository_root()).resolve()
    if not commit or commit.startswith("-"):
        raise ValueError("a commit object is required")
    names = _git(root, "ls-tree", "--name-only", "-z", commit).decode("utf-8").split("\0")
    top_level = {name for name in names if name}
    if "core" not in top_level or not set(_LEGACY_PLUGIN_ROOTS).issubset(top_level):
        raise ValueError("commit does not contain the expected Core tree")
    output = output.expanduser().resolve()
    output.parent.mkdir(parents=True, exist_ok=True)
    archive = subprocess.run(
        ["git", "-C", str(root), "archive", "--format=tar", "--prefix=app/",
         commit, "--", ".", *[f":(exclude){name}" for name in _LEGACY_PLUGIN_ROOTS]],
        check=True, stdout=subprocess.PIPE, stderr=subprocess.PIPE,
    ).stdout
    temporary = output.with_name(f".{output.name}.tmp")
    temporary.write_bytes(archive)
    temporary.replace(output)
    return output


def main() -> None:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--commit", required=True, help="Git commit to package")
    parser.add_argument("--output", required=True, type=Path, help="Destination .tar")
    args = parser.parse_args()
    path = build_archive(args.commit, args.output)
    print(path)


if __name__ == "__main__":
    main()
