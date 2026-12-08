"""mTLS client adapter for the SFTP Manager's remote Linux agent."""
from __future__ import annotations

import json
import re
import ssl
from urllib.error import HTTPError, URLError
from urllib.parse import urlencode
from urllib.request import Request, urlopen

from .agent import AgentError
from .contracts import AgentResult


class SftpHTTPSAgent:
    def __init__(self, endpoints, *, ca_file, certificate, private_key,
                 timeout_seconds=8):
        if not isinstance(endpoints, dict) or not endpoints:
            raise ValueError("agent_endpoints_required")
        if not 1 <= timeout_seconds <= 30:
            raise ValueError("agent_timeout_invalid")
        clean = {}
        for server_id, endpoint in endpoints.items():
            if (not isinstance(server_id, str) or not server_id
                    or not isinstance(endpoint, str)
                    or not endpoint.startswith("https://")
                    or any(char in endpoint for char in "?#@")):
                raise ValueError("agent_endpoint_invalid")
            clean[server_id] = endpoint.rstrip("/")
        self.endpoints = clean
        self.timeout_seconds = timeout_seconds
        self.context = ssl.create_default_context(cafile=ca_file)
        self.context.minimum_version = ssl.TLSVersion.TLSv1_2
        self.context.load_cert_chain(certificate, private_key)

    def capabilities(self, server_id):
        return self._request(server_id, "GET", "/v1/capabilities?" +
                             urlencode({"server_id": server_id}))

    def status(self, server_id):
        return self._request(server_id, "GET", "/v1/status?" +
                             urlencode({"server_id": server_id}))

    def get_operation(self, server_id, operation_id, action, access_id):
        query = urlencode({"server_id": server_id, "operation_id": operation_id,
                           "action": action, "access_id": access_id})
        value = self._request(server_id, "GET", "/v1/operations?" + query)
        try:
            if (set(value) != {"operation_id", "status", "username"}
                    or value["operation_id"] != operation_id
                    or value["status"] not in {"pending", "applied"}
                    or (value["username"] is not None and
                        (not isinstance(value["username"], str)
                         or re.fullmatch(r"sftp_[a-z0-9]{8,27}",
                                         value["username"]) is None))
                    or (value["status"] == "applied" and not value["username"])):
                raise ValueError("operation result shape")
            return AgentResult(**value)
        except (TypeError, ValueError) as exc:
            raise AgentError("agent_response_invalid", 503) from exc

    def create_access(self, server_id, administrative_ref, access_id,
                      operation_id, public_key):
        value = self._request(server_id, "POST", "/v1/accesses/create", {
            "server_id": server_id, "administrative_ref": administrative_ref,
            "access_id": access_id, "operation_id": operation_id,
            "public_key": public_key})
        return AgentResult(**value)

    def revoke_access(self, server_id, access_id, operation_id):
        value = self._request(server_id, "POST", "/v1/accesses/revoke", {
            "server_id": server_id, "access_id": access_id,
            "operation_id": operation_id})
        return AgentResult(**value)

    def replace_key(self, server_id, access_id, operation_id, public_key):
        value = self._request(server_id, "POST", "/v1/accesses/replace-key", {
            "server_id": server_id, "access_id": access_id,
            "operation_id": operation_id, "public_key": public_key})
        return AgentResult(**value)

    def list_accesses(self, server_id, administrative_ref):
        query = urlencode({"server_id": server_id,
                           "administrative_ref": administrative_ref})
        value = self._request(server_id, "GET", "/v1/accesses?" + query)
        rows = value.get("accesses") if isinstance(value, dict) else None
        if not isinstance(rows, list):
            raise AgentError("agent_response_invalid", 503)
        return tuple(rows)

    def _request(self, server_id, method, path, body=None):
        base = self.endpoints.get(server_id)
        if base is None:
            raise AgentError("server_not_authorized", 403)
        url = base + path
        encoded = None if body is None else json.dumps(
            body, separators=(",", ":")).encode("utf-8")
        request = Request(url, data=encoded, method=method,
                          headers={"Accept": "application/json",
                                   "Content-Type": "application/json"})
        try:
            with urlopen(request, context=self.context,
                         timeout=self.timeout_seconds) as response:
                payload = response.read(16385)
                if len(payload) > 16384:
                    raise AgentError("agent_response_too_large", 503)
        except HTTPError as exc:
            if exc.code in (400, 403, 404, 409, 413, 503):
                try:
                    value = json.loads(exc.read(2048))
                    code = value.get("error", "agent_unavailable")
                except Exception:
                    code = "agent_unavailable"
                raise AgentError(code, exc.code) from exc
            raise AgentError("agent_unavailable", 503) from exc
        except (OSError, URLError, TimeoutError) as exc:
            raise AgentError("agent_unavailable", 503) from exc
        try:
            value = json.loads(payload)
        except (ValueError, UnicodeDecodeError) as exc:
            raise AgentError("agent_response_invalid", 503) from exc
        if not isinstance(value, dict):
            raise AgentError("agent_response_invalid", 503)
        return value
