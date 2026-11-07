"""Install the approved Windows wheels with pip's network access disabled."""
import os
from pathlib import Path
import re
import runpy
import sys
import sysconfig


def install(wheelhouse):
    if (sys.implementation.name != "cpython" or sys.version_info[:2] != (3, 12)
            or sysconfig.get_platform() != "win-amd64" or sys.prefix == sys.base_prefix):
        raise SystemExit("O modo offline exige uma venv CPython 3.12 em Windows x64.")

    root = Path(__file__).resolve().parents[1]
    lock = root / "requirements-win-amd64-cp312.lock"

    def entries(path):
        return [line.strip() for line in path.read_text(encoding="utf-8").splitlines()
                if line.strip() and not line.lstrip().startswith("#")]

    pinned = entries(lock)
    if (not all(re.fullmatch(r"[\w.-]+==[\w.-]+ --hash=sha256:[0-9a-f]{64}", line)
                for line in pinned)
            or [line.split(" ")[0] for line in pinned] != entries(root / "requirements-dev.txt")):
        raise SystemExit("O lock offline não corresponde às dependências declaradas.")

    path = Path(wheelhouse)
    if (not path.is_absolute() or path.drive.startswith("\\\\")
            or str(path.resolve()).startswith("\\\\") or not path.is_dir()):
        raise SystemExit("Indique uma wheelhouse local existente.")

    def deny_network(event, args):
        if event.startswith("socket.") and event != "socket.gethostname":
            raise RuntimeError("Rede bloqueada durante a instalação offline.")

    sys.addaudithook(deny_network)
    os.environ["PIP_CONFIG_FILE"] = os.devnull
    sys.argv = [
        "pip", "--isolated", "--disable-pip-version-check", "--keyring-provider", "disabled",
        "install", "--no-input", "--no-cache-dir", "--no-index", "--only-binary=:all:",
        "--require-hashes", "--force-reinstall", "--find-links", str(path.resolve()), "-r", str(lock),
    ]
    runpy.run_module("pip", run_name="__main__", alter_sys=True)


if __name__ == "__main__":
    if len(sys.argv) != 2:
        raise SystemExit("Indique o caminho da wheelhouse.")
    install(sys.argv[1])
