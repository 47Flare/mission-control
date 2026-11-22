"""Small standard-library client for the DEV test-agent API and real login.

The bearer token is supplied by the caller from a private secret store. Client
sessions are obtained only by GET/POST to the normal Atlas login form; this
module never creates, decodes, or injects session cookies.
"""
from __future__ import annotations

from dataclasses import dataclass, field
from html.parser import HTMLParser
import http.cookiejar
import json
from urllib.error import HTTPError, URLError
from urllib.parse import urlencode, urljoin, urlsplit
from urllib.request import HTTPCookieProcessor, HTTPRedirectHandler, Request, build_opener


class AgentClientError(RuntimeError):
    pass


class _CSRFParser(HTMLParser):
    def __init__(self):
        super().__init__()
        self.token = None

    def handle_starttag(self, tag, attrs):
        attributes = dict(attrs)
        if (tag == "input" and attributes.get("name") in {"csrf", "csrf_token"}
                and isinstance(attributes.get("value"), str)):
            self.token = attributes["value"]


def _https_base(value):
    if not isinstance(value, str):
        raise ValueError("https_base_required")
    parsed = urlsplit(value)
    if parsed.scheme != "https" or not parsed.hostname or parsed.username or parsed.password:
        raise ValueError("https_base_required")
    if parsed.query or parsed.fragment:
        raise ValueError("https_base_invalid")
    return value.rstrip("/") + "/"


def _read(opener, url, *, data=None, headers=None, timeout=20):
    request = Request(url, data=data, headers=headers or {}, method="POST" if data is not None else "GET")
    try:
        with opener.open(request, timeout=timeout) as response:
            return response.status, response.geturl(), response.read(2_000_000), dict(response.headers)
    except HTTPError as exc:
        # Never include response bodies or request fields in the exception.
        try:
            exc.read(4096)
        finally:
            raise AgentClientError("atlas_request_rejected:" + str(exc.code)) from None
    except (URLError, TimeoutError, OSError):
        raise AgentClientError("atlas_request_unavailable") from None


class _SameOriginRedirectHandler(HTTPRedirectHandler):
    def __init__(self, base_url):
        super().__init__()
        parsed = urlsplit(base_url)
        self.origin = (parsed.scheme, (parsed.hostname or "").casefold(), parsed.port or 443)

    def redirect_request(self, req, fp, code, msg, headers, newurl):
        target = urlsplit(urljoin(req.full_url, newurl))
        origin = (target.scheme, (target.hostname or "").casefold(), target.port or 443)
        if origin != self.origin:
            return None
        return super().redirect_request(req, fp, code, msg, headers, newurl)


@dataclass(repr=False)
class DevTestAutomationClient:
    base_url: str
    bearer_token: str = field(repr=False)
    timeout: int = 20

    def __post_init__(self):
        self.base_url = _https_base(self.base_url)
        if not isinstance(self.bearer_token, str) or len(self.bearer_token) < 32:
            raise ValueError("agent_token_invalid")
        self._opener = build_opener(_SameOriginRedirectHandler(self.base_url))

    def request(self, method, path, payload=None):
        if not path.startswith("/") or "?" in path or "#" in path:
            raise ValueError("automation_path_invalid")
        data = None if payload is None else json.dumps(payload, separators=(",", ":")).encode()
        headers = {"Authorization": "Bearer " + self.bearer_token,
                   "Accept": "application/json"}
        if data is not None:
            headers["Content-Type"] = "application/json"
        req = Request(urljoin(self.base_url, "internal/dev/test-automation/v1" + path),
                      data=data, headers=headers, method=method.upper())
        try:
            with self._opener.open(req, timeout=self.timeout) as response:
                raw = response.read(1_000_000)
                return response.status, json.loads(raw or b"{}")
        except HTTPError as exc:
            try:
                payload = json.loads(exc.read(16_384) or b"{}")
                error = payload.get("error", "request_rejected")
                if isinstance(error, dict):
                    error = error.get("error", "request_rejected")
                if not isinstance(error, str) or len(error) > 80:
                    error = "request_rejected"
            except (ValueError, TypeError):
                error = "request_rejected"
            raise AgentClientError("automation_request_rejected:" + str(exc.code) + ":" + error) from None
        except (URLError, TimeoutError, OSError, ValueError):
            raise AgentClientError("automation_service_unavailable") from None

    def create_account(self, name):
        return self.request("POST", "/accounts", {"name": name})[1]["account_id"]

    def create_identity(self, account_id, display_name, email, password):
        return self.request("POST", "/identities", {"account_id": account_id,
            "display_name": display_name, "email": email, "password": password})[1]["user_id"]

    def reset_password(self, user_id, password):
        return self.request("POST", "/identities/password-reset",
                            {"user_id": user_id, "password": password})

    def grant(self, user_id, account_id, capability, resource_id="*"):
        return self.request("POST", "/access/grants", {"action": "grant",
            "user_id": user_id, "account_id": account_id, "capability": capability,
            "resource_id": resource_id})

    def revoke(self, user_id, account_id, capability, resource_id="*"):
        return self.request("POST", "/access/grants", {"action": "revoke",
            "user_id": user_id, "account_id": account_id, "capability": capability,
            "resource_id": resource_id})

    def assign_package(self, account_id, package_id):
        return self.request("POST", "/access/packages", {
            "account_id": account_id, "package_id": package_id})

    def associate_service(self, account_id, service_key, reference=""):
        return self.request("POST", "/access/services", {"account_id": account_id,
            "service_key": service_key, "reference": reference})


@dataclass(repr=False)
class AuthenticatedClientSession:
    """Cookie jar acquired through the ordinary login endpoint."""
    base_url: str
    email: str = field(repr=False)
    _opener: object = field(repr=False)
    timeout: int = 20

    def get(self, path):
        if not path.startswith("/") or "?" in path or "#" in path:
            raise ValueError("dashboard_path_invalid")
        return _read(self._opener, urljoin(self.base_url, path), timeout=self.timeout)

    def post(self, path, fields, *, csrf_page=None):
        csrf_page = csrf_page or path
        status, _url, page, _headers = self.get(csrf_page)
        if status != 200:
            raise AgentClientError("csrf_page_unavailable")
        parser = _CSRFParser()
        parser.feed(page.decode("utf-8", errors="replace"))
        if not parser.token:
            raise AgentClientError("csrf_token_unavailable")
        values = dict(fields)
        values["csrf"] = parser.token
        return _read(self._opener, urljoin(self.base_url, path),
                     data=urlencode(values).encode(),
                     headers={"Content-Type": "application/x-www-form-urlencoded"},
                     timeout=self.timeout)

    def logout(self):
        return self.post("/dashboard/logout", {}, csrf_page="/dashboard/client/")


def authenticate_client(base_url, email, password, *, timeout=20):
    """Perform the actual CSRF-protected Atlas client login; no session injection."""
    base_url = _https_base(base_url)
    jar = http.cookiejar.CookieJar()
    opener = build_opener(HTTPCookieProcessor(jar), _SameOriginRedirectHandler(base_url))
    # Use the shared login page and select the normal client role explicitly.
    # The legacy /dashboard/client/login URL is a redirect-only compatibility
    # route and is not the page that owns the current login form.
    login_url = urljoin(base_url, "dashboard/login?as=client")
    status, _url, page, _headers = _read(opener, login_url, timeout=timeout)
    if status != 200:
        raise AgentClientError("client_login_page_unavailable")
    parser = _CSRFParser()
    parser.feed(page.decode("utf-8", errors="replace"))
    if not parser.token:
        raise AgentClientError("csrf_token_unavailable")
    body = urlencode({"csrf": parser.token, "login_as": "client",
                      "email": email, "password": password}).encode()
    status, final_url, _page, _headers = _read(opener, login_url, data=body,
        headers={"Content-Type": "application/x-www-form-urlencoded"}, timeout=timeout)
    if urlsplit(final_url).path not in {"/dashboard/client/", "/dashboard/select-account"}:
        raise AgentClientError("client_login_not_established")
    return AuthenticatedClientSession(base_url, email, opener, timeout)
