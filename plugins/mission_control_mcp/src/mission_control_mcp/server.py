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
from mcp.types import CallToolResult, TextContent, Tool as MCPTool

from . import __version__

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

    @property
    def core_action_endpoint(self):
        return self.core_url + "/oauth/mcp/v1/actions"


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


class CoreActionClient:
    """Protocol adapter to the Core's provider-neutral assistant_actions API."""

    def __init__(self, settings: Settings):
        self.settings = settings

    @staticmethod
    def _access_token():
        access = get_access_token()
        if access is None or "mcp:read" not in access.scopes:
            raise PermissionError("Core action authorization required")
        return access.token

    async def _request(self, method: str, url: str, *, payload: dict | None = None):
        token = self._access_token()
        try:
            timeout = httpx2.Timeout(15.0, connect=5.0)
            async with httpx2.AsyncClient(timeout=timeout, verify=True,
                                          follow_redirects=False) as client:
                response = await client.request(method, url, json=payload,
                    headers={"Authorization": "Bearer " + token,
                             "Content-Type": "application/json"})
            if response.status_code in (401, 403):
                raise PermissionError("Core denied the current action request")
            if response.status_code not in (200, 202):
                logger.warning("Core action endpoint returned HTTP %d", response.status_code)
                raise RuntimeError("Core action endpoint is temporarily unavailable")
            result = response.json()
            if not isinstance(result, dict):
                raise RuntimeError("Core action response is invalid")
            return result
        except (PermissionError, RuntimeError):
            raise
        except Exception as exc:
            logger.warning("Core action adapter unavailable (%s)", type(exc).__name__)
            raise RuntimeError("Core action endpoint is temporarily unavailable") from None

    async def list_actions(self) -> list[dict]:
        from .action_protocol import validate_catalog
        result = await self._request("GET", self.settings.core_action_endpoint)
        if result.get("status") != "ok":
            raise RuntimeError("Core action catalog is unavailable")
        return validate_catalog(result.get("actions"))

    async def call_action(self, action_id: str, arguments: dict) -> dict:
        from urllib.parse import quote
        return await self._request("POST", self.settings.core_action_endpoint + "/" +
            quote(action_id, safe="."), payload=arguments)

    async def execute_approved(self, operation_id: str) -> dict:
        return await self._request("POST", self.settings.core_action_endpoint +
            "/execute-approved", payload={"operation_id": operation_id})


class ActionMCPServer(MCPServer):
    """MCP SDK server that projects the live, caller-authorized Core catalog."""

    def __init__(self, *args, action_client: CoreActionClient, **kwargs):
        self._action_client = action_client
        super().__init__(*args, **kwargs)

    async def list_tools(self):
        from .action_protocol import action_to_mcp_tool
        static_tools = await super().list_tools()
        access = get_access_token()
        if access is None or "mcp:admin" not in access.scopes:
            static_tools = [tool for tool in static_tools
                            if tool.name not in {"search_accounts", "account_entitlements"}]
        actions = await self._action_client.list_actions()
        dynamic = [MCPTool(**action_to_mcp_tool(action)) for action in actions]
        tools = [*static_tools, *dynamic]
        if any(action.get("confirmation_required") is True for action in actions):
            tools.append(MCPTool(
            name="assistant_actions_execute_approved",
            title="Concluir operação confirmada",
            description=("Executa uma operação pendente apenas depois da confirmação "
                         "server-side no Mission Control."),
            inputSchema={"type": "object", "properties": {
                "operation_id": {"type": "string", "pattern": "^[0-9a-f]{32}$"}},
                "required": ["operation_id"], "additionalProperties": False},
            annotations={"readOnlyHint": False, "destructiveHint": True,
                         "openWorldHint": True}))
        return tools

    async def call_tool(self, name, arguments, context=None):
        from .action_protocol import action_id_for_tool, normalized_result_text
        if name == "assistant_actions_execute_approved":
            result = await self._action_client.execute_approved(
                arguments.get("operation_id") if isinstance(arguments, dict) else None)
            return CallToolResult(content=[TextContent(type="text",
                text=normalized_result_text(result))], structured_content=result,
                is_error=result.get("status") != "completed")
        actions = await self._action_client.list_actions()
        action_id = action_id_for_tool(name, actions)
        if action_id is not None:
            if not isinstance(arguments, dict):
                result = {"status": "invalid_request", "reason_code": "request_shape_invalid"}
            else:
                result = await self._action_client.call_action(action_id, arguments)
                if result.get("status") == "awaiting_confirmation":
                    operation_id = result.get("operation_id")
                    result["confirmation_path"] = (
                        "/dashboard/assistant-actions/" + operation_id + "/confirm"
                        if isinstance(operation_id, str) else None)
            return CallToolResult(content=[TextContent(type="text",
                text=normalized_result_text(result))], structured_content=result,
                is_error=result.get("status") not in {"completed", "awaiting_confirmation"})
        return await super().call_tool(name, arguments, context)


def create_server(settings: Settings | None = None, *, action_client=None) -> MCPServer:
    settings = settings or Settings.from_environment()
    verifier = CoreTokenVerifier(settings)
    core = CoreReadClient(settings)
    server = ActionMCPServer(name="47Flare Mission Control", version=__version__,
        instructions=("Consulta e executa apenas as ações expostas pelo catálogo ativo do "
                      "Core 47Flare. O Core aplica permissões e âmbito OAuth atuais. "
                      "Operações sensíveis aguardam confirmação no Mission Control."),
        action_client=action_client or CoreActionClient(settings),
        token_verifier=verifier,
        auth=AuthSettings(issuer_url=settings.issuer_url,
            resource_server_url=settings.resource_uri,
            required_scopes=["mcp:read"], validate_token_resource=True))

    @server.tool()
    async def current_identity() -> dict:
        """Devolve o papel autenticado e se existe um contexto de conta selecionado."""
        return await core.call("current_identity", {})

    @server.tool()
    async def available_accounts() -> list[dict]:
        """Indica apenas se existe uma conta selecionada no Core; não enumera contas."""
        return await core.call("available_accounts", {})

    @server.tool()
    async def available_services() -> list[dict]:
        """Lista serviços ativos da conta atualmente selecionada no Core."""
        return await core.call("available_services", {})

    @server.tool()
    async def effective_permissions() -> list[dict]:
        """Lista permissões efetivas apenas da conta atualmente selecionada no Core."""
        return await core.call("effective_permissions", {})

    @server.tool()
    async def account_entitlements() -> list[dict]:
        """Consulta packages/entitlements da conta selecionada como Superadmin."""
        return await core.call("account_entitlements", {})

    @server.tool()
    async def authorized_resources(resource_type: str, permission: str) -> list[dict]:
        """Descobre recursos da conta selecionada, por tipo e permissão Core declarados."""
        return await core.call("authorized_resources", {
            "resource_type": resource_type, "permission": permission})

    @server.tool()
    async def search_accounts(query: str, page_size: int = 20,
                              cursor: str | None = None) -> dict:
        """Pesquisa apenas contas consentidas e visíveis ao Superadmin MCP."""
        return await core.call("search_accounts", {
            "query": query, "page_size": page_size, "cursor": cursor})

    @server.tool()
    async def search_resources(resource_type: str, permission: str,
                               query: str = "", page_size: int = 20,
                               cursor: str | None = None,
                               service_id: str | None = None) -> dict:
        """Pesquisa recursos autorizados na conta selecionada, com paginação."""
        return await core.call("search_resources", {
            "resource_type": resource_type, "permission": permission,
            "query": query, "page_size": page_size, "cursor": cursor,
            "service_id": service_id})

    @server.tool()
    async def resolve_resource_reference(resource_type: str, permission: str,
                                         reference: str,
                                         service_id: str | None = None) -> dict:
        """Resolve um nome/referência só se houver correspondência exata única."""
        return await core.call("resolve_resource_reference", {
            "resource_type": resource_type, "permission": permission,
            "reference": reference, "service_id": service_id})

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
