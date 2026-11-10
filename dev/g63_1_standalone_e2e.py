"""HTTP proof for a bootstrapped standalone Core instance.

Run in the disposable standalone venv after creating a disposable instance and
bootstrapping its administrator with the interactive CLI. This harness starts
the actual standalone server process and talks only to 127.0.0.1; it does not
use Flask's test client or the synthetic dashboard runner.

Preparation in the disposable venv (choose a fresh temporary ROOT):
  python -m core.standalone init --instance-root ROOT
  python -m core.local_auth_admin bootstrap --database ROOT/standalone.sqlite3
The bootstrap command must run in a TTY and prompts without echoing the
synthetic password. Then run this script with ROOT and the chosen username.
"""
from __future__ import annotations

import argparse
from http.cookiejar import CookieJar
from html.parser import HTMLParser
import json
import os
from pathlib import Path
import re
import signal
import subprocess
import sys
import tempfile
import time
from urllib.error import HTTPError, URLError
from urllib.parse import urlencode
from urllib.request import (HTTPCookieProcessor, ProxyHandler, Request,
                            build_opener)


class _FormFields(HTMLParser):
    def __init__(self):
        super().__init__()
        self.hidden: dict[str, str] = {}

    def handle_starttag(self, tag, attrs):
        if tag.lower() != "input":
            return
        values = dict(attrs)
        if values.get("type", "").lower() == "hidden":
            name = values.get("name")
            if name:
                self.hidden[name] = values.get("value", "")


def _request(opener, url: str, *, method="GET", data=None, headers=None):
    request = Request(url, data=data, headers=headers or {}, method=method)
    try:
        with opener.open(request, timeout=5) as response:
            return response.status, response.geturl(), response.headers, response.read()
    except HTTPError as response:
        return response.code, response.geturl(), response.headers, response.read()


def _csrf_token(body: bytes) -> str:
    fields = _FormFields()
    fields.feed(body.decode("utf-8", errors="replace"))
    for name in ("csrf_token", "csrf"):
        value = fields.hidden.get(name)
        if value and len(value) >= 32:
            return value
    raise RuntimeError("HTML form did not contain a valid hidden CSRF token")


def _cookie_value(jar, name="session"):
    return next((cookie.value for cookie in jar if cookie.name == name), None)


def _opener():
    jar = CookieJar()
    return build_opener(ProxyHandler({}), HTTPCookieProcessor(jar)), jar


def _start_server(python: Path, instance_root: Path, port: int, log_path: Path):
    env = {
        key: os.environ[key]
        for key in ("PATH", "SYSTEMROOT", "WINDIR", "COMSPEC", "PATHEXT")
        if key in os.environ
    }
    # The standalone composition must use its explicit instance root, not a
    # development/lab or operational environment inherited from the caller.
    env.update({
        "PYTHONPATH": str(Path(__file__).resolve().parents[1]),
        "PYTHONNOUSERSITE": "1",
        "PYTHONDONTWRITEBYTECODE": "1",
    })
    argv = [str(python), "-m", "core.standalone", "serve",
            "--instance-root", str(instance_root), "--port", str(port)]
    log = log_path.open("wb")
    options = {"cwd": Path(__file__).resolve().parents[1], "env": env,
               "stdin": subprocess.DEVNULL, "stdout": log, "stderr": log}
    if os.name == "nt":
        options["creationflags"] = subprocess.CREATE_NEW_PROCESS_GROUP
    else:
        options["start_new_session"] = True
    process = subprocess.Popen(argv, **options)
    return process, log


def _probe_composition(python: Path, instance_root: Path):
    """Inspect a fresh factory process without HTTP or installed plugins."""
    code = r'''import importlib.metadata as md, json, sys
from core.standalone import create_standalone_app
app = create_standalone_app(sys.argv[1])
manager = app.extensions["47flare.plugin_manager"]
optional = {"filer_plugin", "maily", "sql_eler", "ticker_gateway",
            "hosting_plugin", "activity_plugin"}
loaded = sorted(name for name in sys.modules
                if name.split(".", 1)[0] in optional)
names = {"47flare-filer-plugin", "47flare-maily-plugin",
         "47flare-database-manager", "47flare-ticker-plugin",
         "47flare-hosting-plugin", "47flare-legacy-activity-plugin"}
installed = sorted((d.metadata.get("Name") or "").lower().replace("_", "-")
                   for d in md.distributions()
                   if (d.metadata.get("Name") or "").lower().replace("_", "-") in names)
result = {"sources": sorted(manager.sources), "states": sorted(manager.states),
          "instances": sorted(manager._instances), "optional_modules": loaded,
          "optional_distributions": installed, "legacy_auth_imported": "auth" in sys.modules,
          "lab_environment": "FLAREBO_LAB" in __import__("os").environ}
print(json.dumps(result, sort_keys=True))
if any(result[key] for key in ("sources", "states", "instances", "optional_modules",
                               "optional_distributions")) or result["legacy_auth_imported"]:
    raise SystemExit(3)
if result["lab_environment"]:
    raise SystemExit(4)
'''
    env = {
        key: os.environ[key]
        for key in ("PATH", "SYSTEMROOT", "WINDIR", "COMSPEC", "PATHEXT")
        if key in os.environ
    }
    env.update({
        "PYTHONPATH": str(Path(__file__).resolve().parents[1]),
        "PYTHONNOUSERSITE": "1",
        "PYTHONDONTWRITEBYTECODE": "1",
    })
    result = subprocess.run(
        [str(python), "-c", code, str(instance_root)],
        cwd=Path(__file__).resolve().parents[1], env=env,
        capture_output=True, text=True, encoding="utf-8", errors="replace",
        timeout=30, check=False,
    )
    if result.returncode != 0:
        raise RuntimeError(
            "standalone composition/import probe failed "
            f"({result.returncode}): {result.stdout.strip()} {result.stderr.strip()}")
    try:
        return json.loads(result.stdout.strip().splitlines()[-1])
    except (IndexError, json.JSONDecodeError) as exc:
        raise RuntimeError("standalone composition probe returned invalid JSON") from exc


def _stop_server(process, log):
    if process.poll() is None:
        try:
            if os.name == "nt":
                process.send_signal(signal.CTRL_BREAK_EVENT)
            else:
                process.send_signal(signal.SIGTERM)
            process.wait(timeout=10)
        except (OSError, subprocess.TimeoutExpired):
            process.terminate()
            try:
                process.wait(timeout=5)
            except subprocess.TimeoutExpired:
                process.kill()
                process.wait(timeout=5)
    log.close()
    return process.poll()


def _wait_health(opener, base_url, process, log_path):
    deadline = time.monotonic() + 20
    last_error = "server did not respond yet"
    while time.monotonic() < deadline:
        if process.poll() is not None:
            tail = log_path.read_text(encoding="utf-8", errors="replace")[-4000:]
            raise RuntimeError(
                f"standalone server exited with {process.returncode}; log tail:\n{tail}")
        try:
            status, _url, _headers, body = _request(opener, base_url + "/core/health")
            if status == 200 and json.loads(body).get("status") == "ok":
                return
            last_error = f"health returned HTTP {status}"
        except (URLError, TimeoutError, json.JSONDecodeError) as exc:
            last_error = type(exc).__name__
        time.sleep(0.2)
    raise RuntimeError(f"standalone server did not become healthy: {last_error}")


def _assert_manager(opener, base_url):
    status, url, _headers, body = _request(
        opener, base_url + "/dashboard/admin/plugins")
    if status != 200:
        raise RuntimeError(f"Plugin Manager returned HTTP {status} ({url})")
    text = body.decode("utf-8", errors="replace")
    if "Plugins" not in text:
        raise RuntimeError("Plugin Manager page title is missing")
    # Read-only standalone UI must not render lifecycle or per-plugin mutation
    # controls, and its serialized catalog must be empty.
    if re.search(r'<[^>]+\bid=["\']plugin-lifecycle["\']', text):
        raise RuntimeError("lab lifecycle controls appeared in standalone UI")
    marker = 'id="plugin-initial-data"'
    if marker in text:
        start = text.index(marker)
        start = text.index(">", start) + 1
        end = text.index("</script>", start)
        data = json.loads(text[start:end])
        if data.get("plugins") != []:
            raise RuntimeError("standalone Plugin Manager catalog is not empty")
    elif "Nenhum plugin" not in text and "No optional plugins" not in text:
        raise RuntimeError("cannot verify empty plugin catalog from manager response")
    return body


def _login_flow(python, instance_root, port, username, password, work_root):
    base_url = f"http://127.0.0.1:{port}"
    process, log = _start_server(
        python, instance_root, port, work_root / f"server-{port}.log")
    try:
        opener, jar = _opener()
        _wait_health(opener, base_url, process, work_root / f"server-{port}.log")
        status, final_url, _headers, _body = _request(
            opener, base_url + "/dashboard/admin/plugins")
        if status == 200 and "/dashboard/login" not in final_url:
            raise RuntimeError("unauthenticated request reached Plugin Manager")
        if status not in {200, 302, 401, 403}:
            raise RuntimeError(f"unauthenticated manager request returned HTTP {status}")
        login_status, _login_url, _headers, login_page = _request(
            opener, base_url + "/dashboard/login")
        if login_status != 200:
            raise RuntimeError(f"login page returned HTTP {login_status}")
        anonymous_cookie = _cookie_value(jar)
        csrf = _csrf_token(login_page)
        bad_payload = urlencode({"username": username, "password": password,
                                 "csrf": "", "csrf_token": ""}).encode("utf-8")
        bad_status, _url, _headers, _body = _request(
            opener, base_url + "/dashboard/login", method="POST", data=bad_payload,
            headers={"Content-Type": "application/x-www-form-urlencoded"})
        if bad_status not in {400, 403}:
            raise RuntimeError(f"login without CSRF returned HTTP {bad_status}")
        # Re-fetch form so the CSRF token is valid even if the rejected request
        # deliberately rotated anonymous session state.
        status, _url, _headers, login_page = _request(
            opener, base_url + "/dashboard/login")
        csrf = _csrf_token(login_page)
        payload = urlencode({"username": username, "password": password,
                             "csrf_token": csrf, "csrf": csrf}).encode("utf-8")
        status, final_url, _headers, body = _request(
            opener, base_url + "/dashboard/login", method="POST", data=payload,
            headers={"Content-Type": "application/x-www-form-urlencoded"})
        if status not in {200, 302, 303}:
            raise RuntimeError(f"valid login returned HTTP {status} ({final_url})")
        if b"47Flare Mission Control" not in body:
            status, final_url, _headers, body = _request(opener, base_url + "/dashboard/")
        if status != 200 or b"47Flare Mission Control" not in body:
            raise RuntimeError(f"Dashboard after login returned HTTP {status}")
        authenticated_cookie = _cookie_value(jar)
        if not authenticated_cookie or authenticated_cookie == anonymous_cookie:
            raise RuntimeError("session cookie did not rotate at successful login")
        _assert_manager(opener, base_url)

        dashboard_csrf = _csrf_token(body)
        state_status, _url, _headers, _body = _request(
            opener, base_url + "/dashboard/admin/plugins/filer/state",
            method="POST", data=json.dumps({"enabled": True}).encode("utf-8"),
            headers={"Content-Type": "application/json",
                     "X-CSRF-Token": dashboard_csrf})
        if state_status not in {404, 405}:
            raise RuntimeError(
                f"standalone Plugin Manager accepted a mutation route: HTTP {state_status}")
        invalid_status, _url, _headers, _body = _request(
            opener, base_url + "/dashboard/logout", method="POST",
            data=urlencode({"csrf": ""}).encode("utf-8"),
            headers={"Content-Type": "application/x-www-form-urlencoded"})
        if invalid_status not in {400, 403}:
            raise RuntimeError(f"logout without CSRF returned HTTP {invalid_status}")
        logout_status, _url, _headers, _body = _request(
            opener, base_url + "/dashboard/logout", method="POST",
            data=urlencode({"csrf": dashboard_csrf}).encode("utf-8"),
            headers={"Content-Type": "application/x-www-form-urlencoded"})
        if logout_status not in {200, 302, 303}:
            raise RuntimeError(f"valid logout returned HTTP {logout_status}")
        status, final_url, _headers, _body = _request(
            opener, base_url + "/dashboard/admin/plugins")
        if status == 200 and "/dashboard/login" not in final_url:
            raise RuntimeError("Plugin Manager remained accessible after logout")
        return {"health": 200, "login": 200, "dashboard": 200,
                "plugin_manager": 200, "logout_csrf_invalid": invalid_status,
                "manager_mutation": state_status,
                "logout": logout_status, "manager_after_logout": status,
                "session_rotated": True}
    finally:
        code = _stop_server(process, log)
        expected_codes = {0, None, -signal.SIGTERM, -signal.SIGINT}
        # Windows reports STATUS_CONTROL_C_EXIT when the server handles the
        # CTRL_BREAK_EVENT used for graceful termination.
        if os.name == "nt":
            expected_codes.update({3221225786, -1073741510})
        if process.poll() is None or code not in expected_codes:
            raise RuntimeError(f"standalone process did not stop cleanly: {code}")


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--instance-root", required=True, type=Path)
    parser.add_argument("--username", required=True)
    parser.add_argument("--python", type=Path, default=Path(sys.executable))
    parser.add_argument("--port", type=int, default=18770)
    args = parser.parse_args()
    instance_root = args.instance_root.expanduser()
    python = args.python.expanduser().resolve(strict=True)
    if not instance_root.is_absolute() or instance_root.is_symlink():
        raise SystemExit("instance root must be an absolute, non-symlink path")
    instance_root = instance_root.resolve(strict=True)
    if not instance_root.is_dir():
        raise SystemExit("instance root must be a directory")
    if not 1024 <= args.port <= 65535:
        raise SystemExit("port must be between 1024 and 65535")
    if not args.username or len(args.username) > 128:
        raise SystemExit("username is invalid")

    from getpass import getpass
    password = getpass("Password sintética do Superadmin já criado: ")
    if not password:
        raise SystemExit("password cannot be empty")

    with tempfile.TemporaryDirectory(prefix="g63-1-e2e-") as temporary:
        work_root = Path(temporary)
        composition = _probe_composition(python, instance_root)
        first = _login_flow(python, instance_root, args.port,
                           args.username, password, work_root)
        second = _login_flow(python, instance_root, args.port,
                            args.username, password, work_root)
        for log_path in work_root.glob("server-*.log"):
            text = log_path.read_text(encoding="utf-8", errors="replace")
            if password in text:
                raise RuntimeError("synthetic password appeared in server logs")
    print(json.dumps({
        "process_http_e2e": "PASS",
        "instance_root": str(instance_root),
        "listen": f"127.0.0.1:{args.port}",
        "plugin_manager": "empty read-only catalog",
        "composition_probe": composition,
        "core_health": "200 before each login flow",
        "first_process_flow": first,
        "process_restart_and_second_login": second,
        "password_echo_or_log_leak": False,
        "uses_flask_test_client": False,
    }, ensure_ascii=False, sort_keys=True))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
