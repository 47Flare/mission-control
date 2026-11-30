"""Official MCP SDK server; OAuth issuance and authorization remain in Core."""
from __future__ import annotations

from dataclasses import dataclass
import logging
import os
import time
from urllib.parse import urlsplit

import httpx2
from mcp.server.auth.middleware.auth_context import get_access_token
from mcp.server.auth.provider import AccessToken, TokenVerifier
from mcp.server.auth.settings import AuthSettings
from mcp.server.mcpserver.server import MCPServer
from mcp.server.transport_security import TransportSecuritySettings

logger = logging.getLogger("47flare.mcp")


@dataclass(frozen=True)
class Settings:
    public_url: str
    core_url: str
    issuer_url: str
    introspection_secret: str
    host: str = "127.0.0.1"
    port: int = 18770
    allowed_origins: tuple[str, ...] = ()

    @classmethod
    def from_environment(cls):
        public_url = os.environ.get("MCP_PUBLIC_URL", "").rstrip("/")
        core_url = os.environ.get("MCP_CORE_URL", "").rstrip("/")
        issuer = os.environ.get("MCP_OAUTH_ISSUER", core_url).rstrip("/")
        secret = os.environ.get("MCP_INTROSPECTION_SECRET", "")
        host = os.environ.get("MCP_BIND_HOST", "127.0.0.1")
        allowed_origins = tuple(item.strip() for item in
            os.environ.get("MCP_ALLOWED_ORIGINS", "").split(",") if item.strip())
        port_text = os.environ.get("MCP_BIND_PORT", "18770")
        try:
            port = int(port_text)
        except ValueError as exc:
            raise ValueError("MCP_BIND_PORT_invalid") from exc
        for label, url in (("MCP_PUBLIC_URL", public_url),
                           ("MCP_CORE_URL", core_url),
                           ("MCP_OAUTH_ISSUER", issuer)):
            parsed = urlsplit(url)
            if (parsed.scheme != "https" or not parsed.netloc
                    or parsed.path not in ("", "/") or parsed.query or parsed.fragment
                    or parsed.username or parsed.password):
                raise ValueError(label + "_must_be_https_origin")
        if (not isinstance(secret, str) or len(secret) < 32
                or not 1024 <= port <= 65535 or not host):
            raise ValueError("mission_control_mcp_configuration_invalid")
        for origin in allowed_origins:
            parsed = urlsplit(origin)
            if (parsed.scheme != "https" or not parsed.netloc or parsed.path
                    or parsed.query or parsed.fragment or parsed.username or parsed.password):
                raise ValueError("MCP_ALLOWED_ORIGINS_must_be_https_origins")
        return cls(public_url, core_url, issuer, secret, host, port, allowed_origins)

    @property
    def resource_uri(self):
        return self.public_url + "/mcp"

    @property
    def introspection_endpoint(self):
        return self.core_url + "/oauth/introspect"

    @property
    def core_tool_endpoint(self):
        return self.core_url + "/oauth/mcp/v1/tools/"


class CoreTokenVerifier(TokenVerifier):
    """No positive cache: each HTTP request rechecks revocation and Core state."""

    def __init__(self, settings: Settings):
        self.settings = settings

    async def verify_token(self, token: str) -> AccessToken | None:
        if (not isinstance(token, str) or not token or len(token) > 8192
                or any(ord(char) < 33 for char in token)):
            return None
        try:
            timeout = httpx2.Timeout(8.0, connect=4.0)
            async with httpx2.AsyncClient(timeout=timeout, verify=True,
                                          follow_redirects=False) as client:
                response = await client.post(self.settings.introspection_endpoint,
                    data={"token": token}, headers={
                        "Authorization": "Bearer " + self.settings.introspection_secret,
                        "Content-Type": "application/x-www-form-urlencoded"})
            if response.status_code != 200:
                logger.warning("Core token introspection failed with HTTP %d", response.status_code)
                return None
            data = response.json()
            aud = data.get("aud")
            if (data.get("active") is not True or data.get("iss") != self.settings.issuer_url
                    or aud != self.settings.resource_uri
                    or not isinstance(data.get("client_id"), str)
                    or not isinstance(data.get("sub"), str)
                    or not isinstance(data.get("exp"), int)):
                return None
            scopes = data.get("scope", "").split()
            if "mcp:read" not in scopes or data["exp"] <= int(time.time()):
                return None
            return AccessToken(token=token, client_id=data["client_id"], scopes=scopes,
                expires_at=data["exp"], resource=aud, subject=data["sub"], claims=data)
        except Exception as exc:
            # Never log request headers, token values, or response bodies.
            logger.warning("Core token introspection unavailable (%s)", type(exc).__name__)
            return None


class CoreReadClient:
    def __init__(self, settings: Settings):
        self.settings = settings

    async def call(self, tool_name: str, arguments: dict):
        access = get_access_token()
        if access is None or "mcp:read" not in access.scopes:
            raise PermissionError("Core MCP read authorization required")
        url = self.settings.core_tool_endpoint + tool_name
        try:
            timeout = httpx2.Timeout(15.0, connect=5.0)
            async with httpx2.AsyncClient(timeout=timeout, verify=True,
                                          follow_redirects=False) as client:
                response = await client.post(url, json=arguments,
                    headers={"Authorization": "Bearer " + access.token,
                             "Content-Type": "application/json"})
            if response.status_code == 401:
                raise PermissionError("Core access token is no longer active")
            if response.status_code == 403:
                raise PermissionError("Core denied this account or operation")
            if response.status_code != 200:
                logger.warning("Core MCP read returned HTTP %d", response.status_code)
                raise RuntimeError("Core MCP read is temporarily unavailable")
            return response.json()
        except (PermissionError, RuntimeError):
            raise
        except Exception as exc:
            logger.warning("Core MCP adapter unavailable (%s)", type(exc).__name__)
            raise RuntimeError("Core MCP read is temporarily unavailable") from None


def create_server(settings: Settings | None = None) -> MCPServer:
    settings = settings or Settings.from_environment()
    verifier = CoreTokenVerifier(settings)
    core = CoreReadClient(settings)
    server = MCPServer(name="47Flare Mission Control", version="0.2.0",
        instructions=("Consulta informação read-only autorizada pelo Core 47Flare. "
                      "Indica sempre a conta quando a ferramenta pede account_id."),
        token_verifier=verifier,
        auth=AuthSettings(issuer_url=settings.issuer_url,
            resource_server_url=settings.resource_uri,
            required_scopes=["mcp:read"], validate_token_resource=True))

    @server.tool()
    async def current_identity() -> dict:
        """Devolve a identidade autenticada e as contas consentidas para esta integração."""
        return await core.call("current_identity", {})

    @server.tool()
    async def available_accounts() -> list[dict]:
        """Lista as contas Core disponíveis neste consentimento MCP."""
        return await core.call("available_accounts", {})

    @server.tool()
    async def available_services(account_id: str) -> list[dict]:
        """Lista serviços ativos acessíveis na conta indicada."""
        return await core.call("available_services", {"account_id": account_id})

    @server.tool()
    async def effective_permissions(account_id: str) -> list[dict]:
        """Lista as permissões efetivas atuais na conta indicada."""
        return await core.call("effective_permissions", {"account_id": account_id})

    @server.tool()
    async def authorized_resources(account_id: str, resource_type: str,
                                   permission: str) -> list[dict]:
        """Descobre recursos autorizados por tipo e permissão Core declarados."""
        return await core.call("authorized_resources", {
            "account_id": account_id, "resource_type": resource_type,
            "permission": permission})

    return server


def main():
    logging.basicConfig(level=os.environ.get("MCP_LOG_LEVEL", "INFO"))
    settings = Settings.from_environment()
    parsed = urlsplit(settings.public_url)
    hostname = parsed.hostname
    if not hostname:
        raise ValueError("MCP_PUBLIC_URL_host_required")
    allowed_hosts = [parsed.netloc]
    public_origin = parsed.scheme + "://" + parsed.netloc
    origins = tuple(dict.fromkeys((public_origin, *settings.allowed_origins)))
    transport_security = TransportSecuritySettings(enable_dns_rebinding_protection=True,
        allowed_hosts=allowed_hosts, allowed_origins=list(origins))
    create_server(settings).run(transport="streamable-http", host=settings.host,
        port=settings.port, transport_security=transport_security)


def check_main():
    """Validate required runtime configuration without printing its values."""
    try:
        Settings.from_environment()
    except Exception as exc:
        logger.error("MCP_CONFIG_INVALID (%s)", type(exc).__name__)
        raise SystemExit(2) from None
    print("MCP_CONFIG_OK")


if __name__ == "__main__":
    main()
