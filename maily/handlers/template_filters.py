"""Template filters owned by the Maily presentation layer."""
from datetime import datetime
from zoneinfo import ZoneInfo
from flask import request


def local_time(value):
    if not value:
        return "—"
    try:
        date = datetime.fromisoformat(value.replace("Z", "+00:00"))
        if date.tzinfo is None:
            return value
        return date.astimezone(ZoneInfo("Europe/Lisbon")).strftime("%d/%m/%Y %H:%M:%S %Z")
    except (ValueError, AttributeError, TypeError):
        return value


def resolve_language():
    requested = request.args.get("lang", "").lower()
    if requested in {"pt", "en"}:
        return requested
    saved = request.cookies.get("47flare_lang", "").lower()
    if saved in {"pt", "en"}:
        return saved
    return request.accept_languages.best_match(["pt", "en"]) or "pt"


def translate_text(portuguese, english):
    return english if resolve_language() == "en" else portuguese


_STATUS_TRANSLATIONS = {
    "active": ("Ativa", "Active"), "suspended": ("Suspensa", "Suspended"),
    "pending_delete": ("Eliminação pendente", "Pending deletion"),
    "pending": ("Pendente", "Pending"), "uncertain": ("Incerto", "Uncertain"),
    "confirmed": ("Confirmado", "Confirmed"), "failed": ("Falhou", "Failed"),
    "available": ("Disponível", "Available"), "unavailable": ("Indisponível", "Unavailable"),
    "unknown": ("Não determinado", "Not determined"),
    "not_determined": ("Não determinado", "Not determined"),
    "restricted": ("Parcialmente restringida", "Partially restricted"),
    "not provided": ("Não fornecido", "Not provided"),
    "available in laboratory": ("Disponível no laboratório", "Available in laboratory"),
    "laboratory catalogue": ("Catálogo de laboratório", "Laboratory catalogue"),
    "not queried in laboratory": ("Não consultado no laboratório", "Not queried in laboratory"),
    "local_catalog": ("Catálogo local", "Local catalogue"), "stalwart": ("Stalwart", "Stalwart"),
    "indisponível": ("Indisponível", "Unavailable"),
    "alias": ("Alias", "Alias"), "forward": ("Encaminhamento", "Forwarder"),
    "create_account": ("Criação de caixa", "Mailbox creation"),
    "create_domain": ("Criação de domínio", "Domain creation"),
    "set_limits": ("Definição de limites", "Set limits"),
    "quota": ("Quota", "Quota"), "password": ("Password", "Password"),
    "alias_create": ("Criação de alias", "Alias creation"),
    "alias_delete": ("Remoção de alias", "Alias removal"),
    "delete_account": ("Eliminação de caixa", "Mailbox deletion"),
    "ready": ("Pronto", "Ready"), "not_configured": ("Não configurado", "Not configured"),
    "api de gestão jmap não anunciada": ("API de gestão JMAP não anunciada", "JMAP management API not advertised"),
    "dns_name_not_found": ("Nome DNS inexistente (NXDOMAIN)", "DNS name does not exist (NXDOMAIN)"),
    "missing": ("Registo DNS ausente", "DNS record absent"),
    "dns_lookup_timeout": ("Tempo limite da consulta DNS", "DNS lookup timed out"),
    "dns_resolver_unavailable": ("Resolver DNS indisponível", "DNS resolver unavailable"),
    "dns_lookup_unavailable": ("Falha de comunicação DNS", "DNS communication failure"),
    "dns_name_invalid": ("Nome DNS inválido", "Invalid DNS name"),
    "dns_name_not_public": ("Nome não público não consultável", "Non-public name cannot be queried"),
    "dns_record_type_not_allowed": ("Tipo de registo não autorizado", "Record type not allowed"),
    "dns_response_invalid": ("Resposta DNS inválida", "Invalid DNS response"),
    "dns_response_limit_exceeded": ("Resposta DNS excede o limite", "DNS response exceeds limit"),
    "match": ("Corresponde", "Match"),
    "mismatch": ("Divergente", "Mismatch"),
    "not_verified": ("Não verificado", "Not verified"),
}


def translate_status(value):
    if not isinstance(value, str):
        return value
    translations = _STATUS_TRANSLATIONS.get(value.lower())
    return translations[1 if resolve_language() == "en" else 0] if translations else value


def format_binary_bytes(value):
    from maily.services.quota_units import format_binary_bytes as _format
    return _format(value, decimal_separator="," if resolve_language() == "pt" else ".")


_MESSAGE_TRANSLATIONS = {
    "Ambiente do processo": "Process environment",
    "Não disponível": "Not available",
    "indisponível": "unavailable",
    "Operações de email desativadas: falta confirmação e reconciliação do fornecedor.":
        "Email operations are disabled until provider confirmation and reconciliation are available.",
    "Não foi possível iniciar a operação de email.": "The email operation could not be started.",
    "O serviço de email está indisponível.": "The email service is unavailable.",
    "O fornecedor não confirmou a criação da caixa.": "The provider did not confirm mailbox creation.",
    "A criação do domínio ficou pendente de reconciliação. Use a mesma chave para consultar o estado; o pedido não será reenviado.":
        "Domain creation is awaiting reconciliation. Use the same key to check its state; the request will not be sent again.",
    "A alteração do domínio aguarda reconciliação. Consulte o estado pela mesma chave; o pedido não será reenviado.":
        "The domain change is awaiting reconciliation. Check its state with the same key; the request will not be sent again.",
    "A alteração foi recusada, a chave conflita ou existe uma operação pendente.":
        "The change was rejected, the key conflicts, or another operation is pending.",
    "O Stalwart não confirmou a alteração do domínio. Consulte o estado antes de iniciar outro pedido.":
        "Stalwart did not confirm the domain change. Check its state before starting another request.",
    "A remoção do domínio aguarda reconciliação. Consulte o estado pela mesma chave; a remoção não será repetida.":
        "Domain deletion is awaiting reconciliation. Check its state with the same key; deletion will not be repeated.",
    "A remoção foi recusada: o domínio pode estar atribuído, ter recursos dependentes ou existir uma operação pendente.":
        "Deletion was rejected: the domain may be assigned, have dependent resources, or have another pending operation.",
    "O Stalwart não confirmou a remoção do domínio. Consulte o estado antes de iniciar outro pedido.":
        "Stalwart did not confirm domain deletion. Check its state before starting another request.",
    "O domínio já existe, a chave conflita ou existe uma operação por reconciliar.":
        "The domain already exists, the key conflicts, or another operation is awaiting reconciliation.",
    "A criação da caixa aguarda reconciliação. Consulte o estado pela mesma chave; a password não foi guardada e a criação não será reenviada.":
        "Mailbox creation is awaiting reconciliation. Check it with the same key; the password was not stored and creation will not be sent again.",
    "A criação foi recusada, a chave conflita ou existe uma operação por reconciliar.":
        "Mailbox creation was rejected, the key conflicts, or another operation is awaiting reconciliation.",
    "O fornecedor confirmou a criação, mas a autorização mudou antes da associação local. O recurso ficou sem associação local e requer reconciliação administrativa; a operação não será repetida.":
        "The provider confirmed creation, but authorization changed before the local assignment. The resource remains unassigned and requires administrator reconciliation; the operation will not be retried.",
    "A operação ficou pendente de reconciliação. Não será repetida automaticamente.":
        "The operation is pending reconciliation. It will not be retried automatically.",
    "Teste de ligação desativado por segurança. Nenhuma consulta externa foi executada.":
        "The connection test is disabled for safety. No external request was made.",
    "O recurso já existe ou está reservado.": "The resource already exists or is reserved.",
    "A quota pretendida é inferior à utilização conhecida.": "The requested quota is below known usage.",
    "A operação destrutiva exige confirmação.": "This destructive operation requires confirmation.",
    "A associação ou permissão atual não autoriza esta operação.": "The current assignment or permission does not authorize this operation.",
    "A chave já foi usada com parâmetros diferentes.": "This idempotency key was already used with different parameters.",
    "A operação já usou esta chave; para password é necessária uma nova ação explícita.": "This operation already used this key; changing a password requires a new explicit action.",
    "Não foi possível confirmar a identidade do recurso sintético.": "The synthetic resource identity could not be confirmed.",
    "A operação ultrapassa os limites configurados.": "The operation exceeds the configured limits.",
    "Os limites não podem ficar abaixo dos recursos ou reservas atuais.": "Limits cannot be lower than current resources or reservations.",
    "Ainda não existem limites configurados para este cliente.": "No limits are configured for this client yet.",
    "Existe uma operação pendente para este recurso.": "An operation for this resource is already pending.",
    "O fornecedor simulado está indisponível.": "The simulated provider is unavailable.",
    "A caixa ainda tem aliases dependentes.": "The mailbox still has dependent aliases.",
    "A caixa tem utilização conhecida e não pode ser eliminada no laboratório.": "The mailbox has known usage and cannot be deleted in the lab.",
    "É necessário obter utilização atual antes de reduzir a quota.": "Current usage must be retrieved before reducing the quota.",
    "A operação simulada não foi concluída; consulte o estado no diário.": "The simulated operation did not complete; check its status in the journal.",
    "O resultado ficou por reconciliar. Use o mesmo pedido para consultar o estado; não será reenviado automaticamente.":
        "The result is awaiting reconciliation. Use the same request to check its state; it will not be resent automatically.",
    "A operação foi recusada, a chave conflita ou existe outra ação por reconciliar.":
        "The operation was rejected, the key conflicts, or another action is awaiting reconciliation.",
    "A operação JMAP não foi confirmada pelo servidor.": "The JMAP operation was not confirmed by the server.",
    "Não foi possível confirmar o reset. A password não ficou guardada nem será reenviada; confirme com o utilizador antes de iniciar outro reset.":
        "The reset could not be confirmed. The password was not stored and will not be resent; check with the user before starting another reset.",
    "A operação da lista ficou pendente de reconciliação. Reenvie a mesma operação com a mesma chave; o Maily só consultará o estado e não repetirá a escrita.":
        "The mailing list operation is awaiting reconciliation. Submit the same operation with the same key; Maily will only check its state and will not repeat the write.",
    "A operação foi recusada, a chave já representa outro pedido ou existe uma operação incompatível.":
        "The operation was rejected, the key already represents another request, or an incompatible operation is pending.",
}


def translate_message(value):
    if resolve_language() != "en" or not isinstance(value, str):
        return value
    return _MESSAGE_TRANSLATIONS.get(value, value)


def install_template_filters(blueprint):
    blueprint.add_app_template_filter(local_time, "maily_local_time")
    @blueprint.app_template_global("maily_language")
    def maily_language():
        return resolve_language()

    blueprint.add_app_template_global(translate_text, "maily_text")
    blueprint.add_app_template_global(translate_status, "maily_status")
    blueprint.add_app_template_global(translate_message, "maily_message")
    blueprint.add_app_template_filter(format_binary_bytes, "maily_bytes")

    @blueprint.app_template_global("maily_language_url")
    def maily_language_url(language):
        from urllib.parse import urlencode
        values = request.args.to_dict(flat=True)
        values["lang"] = language
        return request.path + ("?" + urlencode(values) if values else "")

    @blueprint.after_app_request
    def remember_maily_language(response):
        language = request.args.get("lang", "").lower()
        if language in {"pt", "en"}:
            response.set_cookie("47flare_lang", language, max_age=31536000,
                                secure=request.is_secure, httponly=True, samesite="Lax", path="/")
        return response
