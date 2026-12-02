"""Local administrative commands for a standalone Core instance."""
from __future__ import annotations

import argparse
import hashlib
import getpass
import json
import os
from pathlib import Path
import sys

from .local_auth import LocalAuthStore, _normalize_email


def _authorization_coordinator_for_instance(path: Path):
    coordinator_path = path.parent / "authorization-coordinator.sqlite3"
    if not coordinator_path.exists() and not coordinator_path.is_symlink():
        return None
    from .authorization_coordinator import CoreAuthorizationCoordinator
    return CoreAuthorizationCoordinator(coordinator_path)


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
    store = LocalAuthStore(path,
        authorization_coordinator=_authorization_coordinator_for_instance(path))
    try:
        store.initialize_schema()
        if store.admin_exists():
            print("Bootstrap recusado: já existe uma conta administrativa.", file=sys.stderr)
            return 3
        username = input("Email de login do Superadmin: ").strip()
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
    username = input("Email de login do Superadmin: ").strip()
    current = getpass.getpass("Password actual: ")
    new = getpass.getpass("Nova password: ")
    confirmation = getpass.getpass("Confirmar nova password: ")
    if new != confirmation:
        print("Rotação recusada: confirmação não coincide.", file=sys.stderr)
        return 2
    try:
        changed = LocalAuthStore(path,
            authorization_coordinator=_authorization_coordinator_for_instance(path)
        ).change_admin_password(username,current,new)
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


def unlock_admin_login(database: str | Path) -> int:
    path = Path(database)
    if (not os.name == "posix" or os.geteuid() != 0 or not sys.stdin.isatty()
            or not sys.stdout.isatty()):
        print("Recuperação recusada: exige consola TTY e administração local do sistema operativo.",
              file=sys.stderr)
        return 2
    if (not path.is_absolute() or path.name != "standalone.sqlite3"
            or path.is_symlink() or not path.parent.is_dir() or path.parent.is_symlink()):
        print("Recuperação recusada: caminho de instância inválido.", file=sys.stderr)
        return 2
    try:
        from .standalone import _load_instance
        config, session_key = _load_instance(path.parent)
        if config.get("database") != path.name:
            raise ValueError("instance database mismatch")
        rate_key = __import__("hmac").digest(bytes.fromhex(session_key),
            b"47flare-standalone-rate-limit-v1", "sha256")
        store = LocalAuthStore(path, rate_limit_key=rate_key,
            authorization_coordinator=_authorization_coordinator_for_instance(path))
        username = input("Email de login do Superadmin a desbloquear: ").strip()
        row = store._find_admin(_normalize_email(username))
        if row is None or row["active"] != 1:
            print("Recuperação recusada: identidade indisponível.", file=sys.stderr)
            return 3
        if input("Escreve UNLOCK para confirmar: ").strip() != "UNLOCK":
            print("Recuperação cancelada.")
            return 2
        if not store.unlock_identity(str(row["admin_id"]), "local-os-recovery"):
            print("Recuperação recusada: não foi possível limpar o bloqueio.", file=sys.stderr)
            return 1
    except (OSError, ValueError, RuntimeError):
        print("Recuperação falhou; rever o estado privado da instância.", file=sys.stderr)
        return 1
    print("Tentativas desbloqueadas; a identidade Superadmin e a base de dados foram preservadas.")
    return 0


def recover_admin_password(database: str | Path) -> int:
    """OS-root TTY recovery for an owner who cannot authenticate to the Dashboard."""
    path = Path(database)
    if (os.name != "posix" or os.geteuid() != 0 or not sys.stdin.isatty()
            or not sys.stdout.isatty()):
        print("Recuperação recusada: exige consola TTY e administração local do sistema operativo.",
              file=sys.stderr)
        return 2
    if (not path.is_absolute() or path.name != "standalone.sqlite3"
            or path.is_symlink() or not path.parent.is_dir() or path.parent.is_symlink()):
        print("Recuperação recusada: caminho de instância inválido.", file=sys.stderr)
        return 2
    try:
        import hmac
        from .standalone import _load_instance
        config, session_key = _load_instance(path.parent)
        if config.get("database") != path.name:
            raise ValueError("instance database mismatch")
        rate_key = hmac.digest(bytes.fromhex(session_key),
                               b"47flare-standalone-rate-limit-v1", "sha256")
        store = LocalAuthStore(path, rate_limit_key=rate_key,
            authorization_coordinator=_authorization_coordinator_for_instance(path))
        username = input("Email de login do Superadmin: ").strip()
        new_password = getpass.getpass("Nova password: ")
        confirmation = getpass.getpass("Confirmar nova password: ")
        if new_password != confirmation or input("Escreve RECOVER para confirmar: ").strip() != "RECOVER":
            print("Recuperação cancelada.")
            return 2
        if not store.recover_admin_password(username, new_password):
            print("Recuperação recusada: identidade indisponível.", file=sys.stderr)
            return 3
    except (OSError, ValueError, RuntimeError):
        print("Recuperação falhou; rever o estado privado da instância.", file=sys.stderr)
        return 1
    print("Password recuperada; as sessões anteriores foram invalidadas. Inicia sessão com a nova password.")
    return 0


def migrate_legacy_superadmin_email(database: str | Path) -> int:
    """One-time explicit rename of the historical flareon login, preserving its ID."""
    path = Path(database)
    if (not path.is_absolute() or path.name != "standalone.sqlite3" or path.is_symlink()
            or not path.parent.is_dir() or path.parent.is_symlink()
            or not sys.stdin.isatty() or not sys.stdout.isatty()):
        print("Migração recusada: requer base standalone válida e consola interativa.", file=sys.stderr)
        return 2
    try:
        from .standalone import _load_instance
        config, _ = _load_instance(path.parent)
        if config.get("database") != path.name:
            raise ValueError("instance database mismatch")
        from .administration import AdministrationStore, _email
        target_email = _email(getpass.getpass("Novo email de login (entrada oculta): "))
        confirmation = getpass.getpass("Confirmar email de login (entrada oculta): ")
        if _email(confirmation) != target_email:
            print("Migração cancelada.")
            return 2
        store = AdministrationStore(path,
            authorization_coordinator=_authorization_coordinator_for_instance(path))
        store.initialize_schema()
        store.synchronize_local_admins()
        db = store._connect()
        try:
            row = db.execute("SELECT admin_id,updated_at FROM standalone_admins WHERE username='flareon' "
                             "AND active=1 AND role='superadmin'").fetchone()
            if row is not None:
                actor_ref = hashlib.sha256(row["admin_id"].encode("utf-8")).hexdigest()
                successful_login = db.execute("SELECT occurred_at FROM standalone_auth_audit "
                    "WHERE actor_ref=? AND event='auth.local_login' AND result='authenticated' "
                    "ORDER BY audit_id DESC LIMIT 1", (actor_ref,)).fetchone()
            else:
                successful_login = None
        finally:
            db.close()
        if (row is None or successful_login is None
                or successful_login["occurred_at"] < row["updated_at"]):
            print("Migração recusada: falta autenticação Superadmin posterior à última alteração de credenciais.", file=sys.stderr)
            return 3
        print("A operação altera apenas o email de login e preserva o User ID e a password.")
        if input("Escreve MIGRATE para confirmar: ").strip() != "MIGRATE":
            print("Migração cancelada.")
            return 2
        store.set_superadmin_email(row["admin_id"], target_email,
                                   expected_login="flareon")
    except (OSError, ValueError, RuntimeError):
        print("Migração recusada; rever o estado privado da instância.", file=sys.stderr)
        return 1
    print("Email de login atualizado; User ID e password preservados.")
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
    unlock_parser = commands.add_parser(
        "unlock-admin-login", help="recuperar bloqueio Superadmin via TTY local privilegiado")
    unlock_parser.add_argument("--database", required=True,
                               help="caminho da DB da instância standalone")
    recover_parser = commands.add_parser(
        "recover-admin-password", help="recuperar password via TTY local com privilégios OS")
    recover_parser.add_argument("--database", required=True,
                                help="caminho da DB da instância standalone")
    email_parser = commands.add_parser(
        "migrate-superadmin-email", help="alteração única e confirmada do login histórico flareon")
    email_parser.add_argument("--database", required=True)
    args = parser.parse_args(argv)
    if args.command == "bootstrap":
        return bootstrap(args.database)
    if args.command == "rotate-password":
        return rotate_password(args.database)
    if args.command == "unlock-admin-login":
        return unlock_admin_login(args.database)
    if args.command == "recover-admin-password":
        return recover_admin_password(args.database)
    if args.command == "migrate-superadmin-email":
        return migrate_legacy_superadmin_email(args.database)
    return 2


if __name__ == "__main__":
    raise SystemExit(main())
