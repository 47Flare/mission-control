"""Local administrative commands for a standalone Core instance."""
from __future__ import annotations

import argparse
import getpass
import json
import os
from pathlib import Path
import sys

from .local_auth import LocalAuthStore


def bootstrap(database: str | Path) -> int:
    path = Path(database)
    if (not path.is_absolute() or path.name != "standalone.sqlite3"
            or path.is_symlink() or not path.parent.is_dir()
            or path.parent.is_symlink()):
        print("Bootstrap recusado: caminho de instância inválido.", file=sys.stderr)
        return 2
    marker_path = path.parent / "standalone.json"
    try:
        if marker_path.is_symlink():
            raise ValueError("marker_symlink")
        marker = json.loads(marker_path.read_text(encoding="utf-8"))
        if marker.get("format") != "47flare-standalone-v1":
            raise ValueError("marker_invalid")
        if os.name == "posix" and (path.parent.stat().st_mode & 0o077):
            print("Bootstrap recusado: a pasta da instância não é privada.", file=sys.stderr)
            return 2
    except (OSError, ValueError, json.JSONDecodeError, AttributeError):
        print("Bootstrap recusado: marcador standalone inválido ou ausente.", file=sys.stderr)
        return 2

    if not sys.stdin.isatty() or not sys.stdout.isatty():
        print("Bootstrap recusado: executar numa consola interativa local.", file=sys.stderr)
        return 2
    store = LocalAuthStore(path)
    try:
        store.initialize_schema()
        if store.admin_exists():
            print("Bootstrap recusado: já existe uma conta administrativa.", file=sys.stderr)
            return 3
        username = input("Identificador do Superadmin: ").strip()
        password = getpass.getpass("Password: ")
        confirmation = getpass.getpass("Confirmar password: ")
        if password != confirmation:
            print("Bootstrap recusado: confirmação não coincide.", file=sys.stderr)
            return 2
        store.bootstrap_admin(username, password)
    except RuntimeError as exc:
        if str(exc) == "standalone_admin_already_bootstrapped":
            print("Bootstrap recusado: já existe uma conta administrativa.", file=sys.stderr)
            return 3
        print("Bootstrap falhou; rever a configuração da instância.", file=sys.stderr)
        return 1
    except (ValueError, OSError):
        print("Bootstrap recusado: rever o identificador e os requisitos da password.",
              file=sys.stderr)
        return 2
    print("Conta administrativa standalone criada.")
    return 0


def rotate_password(database: str | Path) -> int:
    path = Path(database)
    if (not path.is_absolute() or path.name != "standalone.sqlite3"
            or path.is_symlink() or not path.parent.is_dir()
            or path.parent.is_symlink()):
        print("Rotação recusada: caminho de instância inválido.", file=sys.stderr)
        return 2
    try:
        marker_path = path.parent / "standalone.json"
        if marker_path.is_symlink():
            raise ValueError("marker_symlink")
        marker = json.loads(marker_path.read_text(encoding="utf-8"))
        if marker.get("format") != "47flare-standalone-v1":
            raise ValueError("marker_invalid")
        if os.name == "posix" and (path.parent.stat().st_mode & 0o077):
            print("Rotação recusada: a pasta da instância não é privada.", file=sys.stderr)
            return 2
    except (OSError, ValueError, json.JSONDecodeError, AttributeError):
        print("Rotação recusada: marcador standalone inválido.", file=sys.stderr)
        return 2
    if not sys.stdin.isatty() or not sys.stdout.isatty():
        print("Rotação recusada: executar numa consola interativa local.", file=sys.stderr)
        return 2
    username = input("Username do Superadmin: ").strip()
    current = getpass.getpass("Password actual: ")
    new = getpass.getpass("Nova password: ")
    confirmation = getpass.getpass("Confirmar nova password: ")
    if new != confirmation:
        print("Rotação recusada: confirmação não coincide.", file=sys.stderr)
        return 2
    try:
        changed = LocalAuthStore(path).change_admin_password(username,current,new)
    except ValueError:
        print("Rotação recusada: a nova password não cumpre os requisitos.", file=sys.stderr)
        return 2
    except (OSError, RuntimeError):
        print("Rotação falhou; rever o estado da instância.", file=sys.stderr)
        return 1
    if not changed:
        print("Rotação recusada: credenciais inválidas ou conta indisponível.", file=sys.stderr)
        return 3
    print("Password alterada; as sessões anteriores foram invalidadas.")
    return 0


def main(argv=None) -> int:
    parser = argparse.ArgumentParser(prog="flarecore-admin")
    commands = parser.add_subparsers(dest="command", required=True)
    bootstrap_parser = commands.add_parser("bootstrap", help="criar o primeiro Superadmin local")
    bootstrap_parser.add_argument("--database", required=True,
                                  help="caminho da DB da instância standalone")
    rotate_parser = commands.add_parser(
        "rotate-password", help="alterar a password local em consola interactiva")
    rotate_parser.add_argument("--database", required=True,
                               help="caminho da DB da instância standalone")
    args = parser.parse_args(argv)
    if args.command == "bootstrap":
        return bootstrap(args.database)
    if args.command == "rotate-password":
        return rotate_password(args.database)
    return 2


if __name__ == "__main__":
    raise SystemExit(main())
