"""Pinned-CA HTTPS transport for the Backup Manager hosting executor."""
from __future__ import annotations

import hashlib
import hmac
import http.client
import json
import re
import secrets
import ssl
import time
from urllib.parse import urlsplit


def canonical_json(value):
    return json.dumps(value, ensure_ascii=True, sort_keys=True,
                      separators=(",", ":")).encode("ascii")


class ExecutorTransportError(RuntimeError):
    pass


class BackupExecutorClient:
    def __init__(self, config, *, timeout=3700):
        if not isinstance(config, dict) or set(config) != {"url", "ca_pem", "hmac_key"}:
            raise ExecutorTransportError("executor_config_invalid")
        if not isinstance(config["url"], str):
            raise ExecutorTransportError("executor_url_invalid")
        parsed = urlsplit(config["url"])
        if (parsed.scheme != "https" or not parsed.hostname or parsed.username
                or parsed.password or parsed.path not in ("", "/")
                or parsed.query or parsed.fragment):
            raise ExecutorTransportError("executor_url_invalid")
        try:
            key = bytes.fromhex(config["hmac_key"])
        except (ValueError, TypeError) as exc:
            raise ExecutorTransportError("executor_key_invalid") from exc
        if len(key) < 32 or not isinstance(config["ca_pem"], str) or len(config["ca_pem"]) > 64_000:
            raise ExecutorTransportError("executor_config_invalid")
        if type(timeout) is not int or not 1 <= timeout <= 3700:
            raise ExecutorTransportError("executor_timeout_invalid")
        self.endpoint, self.key, self.timeout = parsed, key, timeout
        try:
            self.context = ssl.create_default_context(cadata=config["ca_pem"])
        except (ValueError, ssl.SSLError) as exc:
            raise ExecutorTransportError("executor_ca_invalid") from exc

    def stream_backup(self, site_resource_id, database_resource_ids):
        if (not isinstance(site_resource_id, str)
                or not re.fullmatch(r"[A-Za-z0-9_-]{1,96}", site_resource_id)
                or not isinstance(database_resource_ids, (list, tuple))
                or not 1 <= len(database_resource_ids) <= 32
                or any(not isinstance(item, str) or not re.fullmatch(
                    r"[A-Za-z0-9_-]{1,96}", item) for item in database_resource_ids)
                or len(set(database_resource_ids)) != len(database_resource_ids)):
            raise ExecutorTransportError("executor_request_invalid")
        request = {"version": 1, "nonce": secrets.token_urlsafe(24),
                   "timestamp": int(time.time()), "site_id": site_resource_id,
                   "database_ids": list(database_resource_ids)}
        body = canonical_json(request)
        signature = hmac.new(self.key, body, hashlib.sha256).hexdigest()
        connection = http.client.HTTPSConnection(
            self.endpoint.hostname, self.endpoint.port or 443,
            timeout=self.timeout, context=self.context)
        response = None
        try:
            connection.request("POST", "/v1/backup", body=body, headers={
                "Content-Type": "application/json", "Content-Length": str(len(body)),
                "X-Backup-Signature": signature, "Connection": "close"})
            response = connection.getresponse()
            if (response.status != 200 or response.getheader("Content-Type", "").lower() != "application/zip"
                    or response.getheader("Transfer-Encoding") is not None):
                raise ExecutorTransportError("executor_denied")
            length = response.getheader("Content-Length")
            if length is None or not length.isdigit() or int(length) > 1024 * 1024 * 1024:
                raise ExecutorTransportError("executor_response_limit")
            remaining = int(length)
            while remaining:
                chunk = response.read(min(64 * 1024, remaining))
                if not chunk:
                    raise ExecutorTransportError("executor_response_truncated")
                remaining -= len(chunk)
                yield chunk
            if response.read(1):
                raise ExecutorTransportError("executor_response_invalid")
        except (OSError, ssl.SSLError, http.client.HTTPException) as exc:
            raise ExecutorTransportError("executor_unavailable") from exc
        finally:
            if response is not None:
                response.close()
            connection.close()
