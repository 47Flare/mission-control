"""Stable errors shared between the Maily service and its provider adapters."""


class EmailProviderError(Exception):
    """Sanitized failure raised by an Email provider boundary."""


_SAFE_PROVIDER_CODES = {
    "Não configurado": "not_configured",
    "Fornecedor de email indisponível": "provider_not_configured",
    "Configuração HTTPS inválida": "endpoint_invalid",
    "Destino Stalwart não autorizado": "endpoint_not_allowlisted",
    "Redirecionamento rejeitado": "redirect_rejected",
    "Autenticação ou autorização Stalwart recusada": "authentication_or_authorization_denied",
    "Stalwart indisponível": "http_service_unavailable",
    "Resposta Stalwart excede o limite": "http_response_too_large",
    "Tempo limite ao consultar Stalwart": "stalwart_timeout",
    "Falha de ligação ao Stalwart": "stalwart_connection_failed",
    "Resposta Stalwart inválida": "invalid_http_response",
    "Operação JMAP Stalwart recusada": "jmap_method_rejected",
    "Resposta JMAP Stalwart inválida": "invalid_jmap_response",
    "Inventário JMAP Stalwart inválido": "invalid_jmap_inventory",
    "Inventário JMAP Stalwart incompleto": "incomplete_jmap_inventory",
    "Página JMAP Stalwart incompleta": "incomplete_jmap_page",
    "Inventário Stalwart excede o limite": "inventory_limit_exceeded",
    "API de gestão JMAP não anunciada pelo servidor": "jmap_management_capability_missing",
    "Stalwart não está pronto": "stalwart_not_ready",
    "Domínio Stalwart inválido": "invalid_domain_projection",
    "Conta Stalwart inválida": "invalid_account_projection",
    "Quota Stalwart inválida": "invalid_quota_projection",
    "Permissões Stalwart inválidas": "invalid_permissions_projection",
}


def safe_provider_error_code(error):
    """Map only known, provider-owned messages to log-safe stable codes."""
    return _SAFE_PROVIDER_CODES.get(str(error), "provider_error_unspecified")
