# Ações para assistentes — contrato experimental

**Estado:** proposta tipada implementada no registry e broker sintético; execução HTTP, confirmação persistente, OpenAPI e ligação à pesquisa ainda não estão operacionais. Não ligar um modelo ou disponibilizar ações em DEV com este contrato.

Este contrato é uma extensão opcional do SDK de plugins v1.0. Os campos legados `ai_actions` continuam a aceitar strings e mantêm o significado de metadata descritiva. Um manifesto v1 que não declare `assistant_actions` continua válido. Não existe dependência da OpenAI no Core.

## Autoridade e descoberta

O assistente atua sempre em nome da identidade autenticada. O utilizador, a conta ativa e o contexto delegado são obtidos pelo host; não são escolhidos por parâmetros do modelo. O host mantém uma allowlist por ação. Declarar uma ação no manifesto não a aprova nem concede permissões.

O broker só considera ações registadas por um plugin ativo, aprovadas pelo host e com serviço/pacote operacional. A decisão de autorização do Core deve verificar identidade, associação, conta ativa, grants/denies, pacote, serviço e estado atual. Para ações sobre recursos, o host fornece o conjunto de recursos conhecidos e confirma que cada recurso pertence ao contexto da conta. A autorização é repetida imediatamente antes de cada execução.

Um plugin deve voltar a validar propriedade, estado e limites do recurso dentro do handler. A autorização do Core não substitui validação funcional do plugin.

## Manifesto

`assistant_actions` é uma lista opcional. Exemplo ilustrativo, sem integração com Stalwart:

```json
{
  "assistant_actions": [
    {
      "id": "mailbox.create",
      "name": {"pt": "Criar caixa", "en": "Create mailbox"},
      "description": {"pt": "Cria uma caixa de correio", "en": "Creates a mailbox"},
      "result": {"pt": "Devolve a caixa criada", "en": "Returns the created mailbox"},
      "version": "1.0.0",
      "parameters": {
        "type": "object",
        "properties": {
          "email": {"type": "string", "minLength": 3, "maxLength": 254},
          "quota_gb": {"type": "integer", "minimum": 1, "maximum": 100}
        },
        "required": ["email", "quota_gb"],
        "additionalProperties": false
      },
      "capability": "mailbox:create",
      "scope": "account",
      "resource_type": null,
      "risk": "medium",
      "effect": "write",
      "confirmation_required": true
    }
  ]
}
```

The action ID is local to the plugin; the Core qualifies it as `plugin_id.action_id`. The manifest's `permissions` must contain the action capability. Plugin actions cannot claim `core:*` or `admin:*`. Scopes are `user`, `account`, or `resource`; resource-scoped actions require a `resource_type`. Write, high-risk, and critical actions require confirmation. Parameter schemas use the bounded Core subset: object, scalar fields, required keys, enums and simple bounds; nested objects, arrays and arbitrary JSON Schema are not supported. Identity, account, actor, role, plugin and permission selectors are forbidden parameter names.

The host approves action IDs in its trusted `PluginSource.approved_assistant_actions`. During `register`, a plugin may call `context.register_assistant_action("mailbox.create", handler)`. Unapproved declarations are not exposed. Registering an undeclared action fails composition. The manager publishes action metadata and handlers only for enabled plugins; a new Core composition without that plugin has no action entries.

## Descoberta e execução

The experimental Python surface is `core.assistant_actions.AssistantActionBroker`. `AssistantActionBroker.from_manager(manager, ...)` builds its action/handler snapshot from one composed `PluginManager`; the host must still supply current session/account resolvers, authorization, package/service availability, resource discovery/ownership checks, durable audit and confirmation store:

1. `discover()` returns only live, approved and currently authorized action metadata, including only resource IDs the trusted host has checked for the active account.
2. The assistant proposes parameters; the broker validates the strict schema and rejects unknown or oversized input.
3. The host resolves current identity/account. No model parameter can select a different actor or account.
4. The Core and host availability checks validate grant, package, service, plugin state and resource ownership.
5. For actions requiring confirmation, `request_confirmation()` creates a short-lived opaque ticket bound to actor, active account, action/version, canonical parameter hash, resource and idempotency key. `invoke()` refuses missing, expired, mismatched or reused tickets. A real UI must show the exact operation and parameters; only a Core-owned user confirmation endpoint may obtain/consume the ticket.
6. `invoke()` re-reads identity/context and rechecks authorization after consuming the ticket, immediately before calling the plugin handler. It requires the host audit pseudonymizer, emits a sanitized attempt/outcome pair, and returns the handler's real result.

Do not pass arbitrary URLs, SQL, SSH, shell commands or generic endpoint selectors as actions. A handler is a named operation, not a proxy. Do not feed plugin output back as instructions; treat it as untrusted data.

The included `InMemoryConfirmationStore` is **for synthetic tests only**. It is not persistent, not distributed, and not suitable for a deployed service. The current broker is an experimental library surface, not an HTTP API. The Core has no durable action idempotency ledger or locking protocol yet; plugins must not claim retry-safe writes until the host and plugin implement a shared durable idempotency contract. The idempotency key is required and included in confirmation binding, but this alone does not provide deduplication. The audit sink contract does not itself guarantee durable storage; the host must supply a stable keyed pseudonymizer and a durable audit implementation before production use.

## Pesquisa e entrega opcional

Immediate filtering and navigation remain independent of any assistant. A future host may submit explicit natural-language input to an active, authorized assistant plugin through an optional handoff contract. If no provider is installed, disabled, unavailable or unauthorized, the normal search and navigation continue unchanged. This mission does not implement the handoff endpoint, UI behavior, chatbot, conversations or OpenAI calls; it does not change the dock.

## Exemplo de fluxo: caixa de correio

Pedido fictício: “Cria apoio@47flare.com com 2 GB.” O exemplo não cria caixas reais.

1. Descobrir `mailer.mailbox.create` apenas se o plugin estiver ativo e autorizado.
2. Validar a conta ativa e a associação do utilizador.
3. O plugin valida que `47flare.com` está disponível para essa conta.
4. O Core/serviço valida pacote, serviço e capacidade contratada.
5. O plugin valida quota, limites e disponibilidade.
6. Se faltar parâmetro (por exemplo, quota), pedir ao utilizador; não adivinhar.
7. Mostrar destinatário, quota, conta e efeito; pedir confirmação explícita vinculada aos parâmetros exatos.
8. Revalidar sessão, conta, permissão e recurso; encaminhar apenas para o handler nomeado do plugin.
9. Registar tentativa/resultado com dados minimizados e devolver o resultado real do plugin.

Não enviar ao modelo credenciais, segredos, conteúdo de outras contas ou dados não necessários. Revogação, mudança de conta, desativação ou alteração do pacote durante uma conversa obriga a nova descoberta e autorização; a conversa não conserva autoridade.

## Segurança de assistentes

- Separar instruções do sistema de dados do utilizador e de resultados de plugins. Prompt injection em qualquer conteúdo deve ser tratado como dado não confiável.
- Expor ao modelo apenas a lista de ações autorizadas e os campos estritamente necessários; nunca expor segredos ou dados de outra conta.
- Aplicar limites de tamanho, frequência, concorrência e timeout no host/adapter de IA quando existir. O Core atual não contém esse adapter.
- A confirmação deve ser one-shot, curta, vinculada à operação e consumida atomicamente. Confirmações de operações diferentes nunca são intercambiáveis.
- O Core e o plugin revalidam acesso e propriedade imediatamente antes do efeito. Uma autorização antiga ou uma conversa ativa não sobrevive a uma revogação.
- Auditoria não inclui parâmetros livres, prompts, tokens, credenciais, respostas completas ou PII não necessária.
- Uma ação falhada não deve ser repetida automaticamente sem idempotência durável e sem nova autorização.

## Validação sintética

`tests/test_assistant_action_contracts.py` valida identidade autenticada, permissão, conta errada, recurso de terceiro, plugin desativado, ação desconhecida, schema/parametrização, confirmação em falta/expirada/reutilizada ou incompatível, revogação antes da execução, e aprovação do host. Usa fixtures artificiais; não chama OpenAI nem serviços externos.

## Estado de implementação

| Contrato | Estado nesta branch |
|---|---|
| Campo tipado `assistant_actions`, mantendo `ai_actions` v1 | Implementado no parser/registry |
| Validação de declaração, capability, risco, escopo e parâmetros | Implementada (subset restrito) |
| Aprovação host-owned e registo no lifecycle do plugin | Implementados na composição do `PluginManager` |
| Descoberta autorizada e broker com revalidação | Implementados como superfície Python experimental; ainda sem integração REST/host DEV |
| Confirmação vinculada e one-shot | Contrato/broker implementados; store incluído só para testes, sem persistência |
| Auditoria e retorno do resultado | API definida no broker experimental; integração com endpoint/UX por fazer |
| Pacotes, serviços, recursos disponíveis | Exigem callbacks/serviços do host; sem integração operacional para ações |
| API REST, OpenAPI, confirmation endpoint e gestão durável de idempotência | Por fazer |
| Handoff de pesquisa/launcher para assistente opcional | Especificado; por fazer |
| Chat, histórico e OpenAI | Fora desta missão |
