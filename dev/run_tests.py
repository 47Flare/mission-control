"""Run the BO unittest suite with synthetic fixtures and process-local guards."""
import os
import re
from pathlib import Path
import sys
import sqlite3
import tempfile
import unittest


ROOT = Path(__file__).resolve().parents[1]
MEMORY_URI = re.compile(r"file:ticker_lab_[0-9a-f]{32}\?mode=memory&cache=shared")


def run():
    venv = ROOT / ".venv"
    if (sys.version_info[:2] != (3, 12) or not sys.flags.isolated
            or venv.is_symlink() or Path(sys.prefix).resolve() != venv
            or sys.prefix == sys.base_prefix):
        raise SystemExit("Use Python 3.12 da .venv local através de dev/test.ps1.")
    config = (venv / "pyvenv.cfg").read_text(encoding="utf-8").splitlines()
    if "include-system-site-packages = false" not in config:
        raise SystemExit("A .venv deve excluir os pacotes globais.")
    tests = ROOT / "tests"
    if not (tests / "test_panel.py").is_file():
        raise SystemExit("Fixture sintética do painel em falta.")

    with tempfile.TemporaryDirectory(prefix="bo-tests-", dir=venv) as directory:
        sandbox = Path(directory).resolve()
        # Discard inherited credentials, proxies and application settings.
        system = {key: os.environ[key] for key in ("SYSTEMROOT", "WINDIR") if key in os.environ}
        os.environ.clear()
        os.environ.update(system, FLAREBO_LAB="1", FLAREBO_ADMIN_EMAIL="admin@example.test",
                          FLAREBO_CLIENTS_DB=str(sandbox / "clients.sqlite"),
                          FLAREBO_LAB_ROOT=str(sandbox),
                          TEMP=directory, TMP=directory, TMPDIR=directory)
        tempfile.tempdir = directory
        os.chdir(ROOT)

        def guard(event, args):
            if event.startswith("socket.") and event != "socket.__new__":
                raise OSError("Rede bloqueada no laboratório")
            if event == "subprocess.Popen" or event in {
                "os.system", "os.startfile", "os.startfile/2", "os.exec", "os.spawn",
                "os.posix_spawn", "os.fork", "os.forkpty",
            }:
                raise OSError("Processos externos bloqueados no laboratório")
            if event == "sqlite3.connect":
                target = os.fsdecode(args[0])
                if target != ":memory:" and not MEMORY_URI.fullmatch(target) and (
                    not Path(target).is_absolute()
                    or not Path(target).resolve().is_relative_to(sandbox)
                ):
                    raise OSError("SQLite fora da área sintética do laboratório")
            if event == "sqlite3.load_extension":
                raise OSError("Extensões SQLite bloqueadas no laboratório")

        def sqlite_authorizer(action, arg1, arg2, database, source):
            if action == sqlite3.SQLITE_ATTACH:
                return sqlite3.SQLITE_DENY
            return sqlite3.SQLITE_OK

        connect = sqlite3.connect

        def synthetic_connect(database, *args, **kwargs):
            if MEMORY_URI.fullmatch(os.fsdecode(database)):
                uri = args[6] if len(args) > 6 else kwargs.get("uri", False)
                if uri is not True:
                    raise OSError("A base partilhada em memória exige uri=True")
            connection = connect(database, *args, **kwargs)
            connection.set_authorizer(sqlite_authorizer)
            return connection

        sys.addaudithook(guard)
        sqlite3.connect = sqlite3.dbapi2.connect = synthetic_connect
        sys.path[:0] = [str(tests), str(ROOT)]
        suite = unittest.defaultTestLoader.discover(str(tests), pattern="test_*.py")
        result = unittest.TextTestRunner(verbosity=2).run(suite)
        failed = len(result.failures) + len(result.errors) + len(result.unexpectedSuccesses)
        skipped = len(result.skipped)
        expected_failures = len(result.expectedFailures)
        passed = result.testsRun - failed - skipped - expected_failures
        print(f"Executados: {result.testsRun} | aprovados: {passed} | "
              f"falhas/erros: {failed} | ignorados: {skipped} | "
              f"falhas esperadas: {expected_failures}", flush=True)
        return 0 if result.testsRun and result.wasSuccessful() else 1


if __name__ == "__main__":
    sys.exit(run())
