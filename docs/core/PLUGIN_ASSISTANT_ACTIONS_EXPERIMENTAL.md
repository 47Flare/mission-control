# Ações para assistentes — contrato experimental

**Estado:** o candidato MCP 0.3.0 nesta linha integra catálogo Core dinâmico, broker, confirmação persistente sessão+CSRF, ledger/idempotência e adapter MCP SDK. A seleção de conta permanece server-held e limitada ao consentimento OAuth; identidade, sessão, permissões, service/resource grants e scope são revalidados no Core. O catálogo e as políticas host-owned continuam fechados por omissão: este código não ativa ações em DEV nem concede acesso por declarar um handler. A elegibilidade de cada plugin/action depende de um pin host-owned exacto e do estado operacional do plugin. Os testes usam identidades, contas e recursos sintéticos.

Este contrato é uma extensão opcional do SDK de plugins v1.0. Os campos legados `ai_actions` continuam a aceitar strings e mantêm o significado de metadata descritiva. Um manifesto v1 que não declare `assistant_actions` continua válido. Não existe dependência da OpenAI no Core.

## Autoridade e descoberta

O assistente atua sempre em nome da identidade autenticada. O utilizador e o contexto são obtidos pelo host; não são escolhidos por parâmetros do modelo. Em OAuth com várias contas, o utilizador escolhe o contexto na página Core `/dashboard/assistant-actions/account-context`, protegida por sessão e CSRF. A escolha persiste cifrada e ligada à família/client/actor/versão de sessão; cada pedido revalida consentimento, família, conta ativa e permissões. O catálogo MCP não devolve IDs nem enumera contas/recursos. A composição do host controla quais os plugins confiáveis que podem publicar catálogo dinâmico; declarar uma ação no manifesto nunca concede a permissão Core.

O broker só considera ações registadas por um plugin ativo, aprovadas pelo host e com serviço/pacote operacional. A decisão de autorização do Core verifica identidade, associação, conta ativa, grants/denies, pacote, serviço e estado atual. Referências de recursos são verificadas na execução; IDs de recursos não entram no catálogo visível ao modelo. A autorização é repetida imediatamente antes de cada execução.

Um plugin deve voltar a validar propriedade, estado e limites do recurso dentro do handler. A autorização do Core não substitui validação funcional do plugin.

Para handlers que precisam repetir a verificação de autorização imediatamente antes de uma operação de negócio, o broker pode injetar `assistant_action_context` como argumento nomeado, apenas quando o handler declarar explicitamente esse parâmetro. É uma vista Core-owned efémera e lease-bound; não é adicionada a `PluginServices`, ao contexto persistente do plugin ou aos parâmetros MCP. Consulte [Contexto efémero de ação do plugin v1](PLUGIN_ASSISTANT_ACTION_CONTEXT_V1.md) para a API estreita e os requisitos de lifecycle. O contexto revalida apenas a action/versão/capability/conta/serviço/recursos já vinculados à chamada e não fornece `AuthorizationService` nem callbacks de permissão arbitrária.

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

The action ID is local to the plugin; the Core qualifies it as `plugin_id.action_id`. The manifest's `permissions` must contain the action capability. Plugin actions cannot claim `core:*` or `admin:*`. Scopes are `user`, `account`, or `resource`; resource-scoped actions require a `resource_type`. Write, high-risk, and critical actions require confirmation. The candidate parameter schema supports bounded objects and arrays, scalar types, enums and simple bounds; arbitrary JSON Schema is not supported. Identity, account, tenant, actor, session, client, credential, role, plugin and permission selectors are forbidden parameter names. Input schemas may use the strict JSON Schema annotation `writeOnly: true`; false or non-boolean values and any `writeOnly` result schema are rejected. The confirmation page recursively replaces these input values with `[valor sensível omitido]`, while authorization and idempotency bindings still cover the complete canonical input held in the encrypted ledger. This annotation does not hide a value from the model or MCP client: never pass passwords, tokens, private keys or credentials as MCP arguments. Credential changes must use an existing opaque host-issued secret reference or a Core session+CSRF form outside the assistant conversation. Operation classification maps to exact OAuth scopes (`mcp:read`, `mcp:write`, `mcp:execute`, `mcp:delete`, `mcp:admin`). `mcp:read` remains required for MCP tools and each mutating action additionally requires its operation scope. Scopes are necessary, never sufficient; Core permissions, package/service status and current resource checks still apply. The branch candidate's written scopes are not published to DEV.

For host-owned cross-account resource-edge actions, the plugin manifest cannot set the confirmation class. The exact Core target policy fixes `confirmation_class="privileged"` and its policy revision; the candidate rejects target policies without that class, hides critical edge actions without the matching Core command factory and receipt resolver, and rejects a manifest that under-declares the action as lower-risk or non-confirmable. The class and revision are part of the encrypted confirmation binding, so a policy revision change invalidates a pending ticket during display, approval or execution. The Core confirmation page states that the association grants the destination account access to the resource. This remains a candidate contract and is not an active DEV policy.

The host approves action IDs in its trusted `PluginSource.approved_assistant_actions`. During `register`, a plugin may call `context.register_assistant_action("mailbox.create", handler)`. Unapproved declarations are not exposed. Registering an undeclared action fails composition. The manager publishes action metadata and handlers only for enabled plugins; a new Core composition without that plugin has no action entries.

For optional installed distributions, the private `plugins.json` host catalog can carry `assistant_action_catalog_enabled` (default `false`) and `assistant_action_approvals`, a mapping of fully qualified action ID to exact manifest action version. The flag is a kill switch: when false, no action is approved even if the mapping is populated. When true, only entries whose exact ID and version match the verified wheel manifest become the `PluginSource.approved_assistant_actions` set; a stale version is hidden, an unknown ID or wildcard makes the host spec invalid, and an empty map still exposes no action. Optional plugins never receive the dynamic all-declared-actions mode from this file. This allowlist controls catalog/handler registration only; it does not grant capabilities, OAuth scopes, Core permissions, package/service entitlements, resource authorization, confirmation class, or target bindings. Each of those remains an independent host-owned check. Existing catalog entries that omit both fields remain unchanged and expose no assistant actions.

## Descoberta e execução

The protocol-neutral boundary is `core.assistant_action_runtime.AssistantActionRuntime`; `AssistantActionBroker.from_manager(manager, ...)` builds its action/handler snapshot from one composed `PluginManager`. Core currently supplies the session/account resolvers, authorization, package/service availability, Registry resource checks, durable audit and SQLite confirmation/idempotency store. Its candidate HTTP surface is `GET /oauth/mcp/v1/actions`, `POST /oauth/mcp/v1/actions/<action_id>` and `POST /oauth/mcp/v1/actions/execute-approved`; each request re-resolves the OAuth principal. The MCP adapter translates that catalog to standard MCP tool schemas and calls those endpoints using the current bearer token:

1. `discover()` returns only live, approved and currently authorized action metadata for the server-held active account; account/resource identifiers are omitted from the model-visible catalog.
2. The assistant proposes parameters; the broker validates the strict schema and rejects unknown or oversized input.
3. The host resolves current identity/account. No model parameter can select a different actor or account.
4. The Core and host availability checks validate grant, package, service, plugin state and resource ownership.
5. For actions requiring confirmation, `request_confirmation()` stores encrypted, bounded operation details in a SQLite ledger and returns only an operation reference, never a secret to the model. The Core session+CSRF page displays the exact operation and a redacted projection of any `writeOnly` input. A client can confirm only its own still-live action; the POST rechecks family, session, scope, active account and effective permission. The uncommitted Superadmin candidate uses a read-only preflight to expose eligible actions and render confirmation; GET never issues authority. Only the authenticated Core session POST may issue an exact short-lived OAuth-family-bound `resource_authorization` grant, after which the ledger approval is recorded. Invocation consumes approval and idempotency claim atomically, then rechecks the live OAuth family, grant, identity, permission, service and resource before the handler. This candidate has not yet passed Atlas review.
6. `invoke()` re-reads identity/context and rechecks authorization after consuming the ticket, immediately before calling the plugin handler. It requires the host audit pseudonymizer, emits a sanitized attempt/outcome pair, and returns the handler's real result.

Do not pass arbitrary URLs, SQL, SSH, shell commands or generic endpoint selectors as actions. A handler is a named operation, not a proxy. Do not feed plugin output back as instructions; treat it as untrusted data.

The included `InMemoryConfirmationStore` remains **for synthetic tests only**. Core initializes the SQLite ledger using the dedicated private `assistant-actions.key` (32 random bytes), separate from Flask session and rate-limit keys. Pending payloads are encrypted; approvals are one-shot; idempotency claims/tombstones are durable. A retry of a completed Core confirmation returns an explicit `completed` receipt with a keyed result digest and `replayed=true`; it does not rerun the handler, and the Core ledger does not retain the result body. If the key is missing while the ledger exists, startup fails instead of generating a replacement. Backups must include the ledger database and matching key as one protected set; key rotation requires an approved versioned migration and there is no fallback to another key. Preserve the existing standalone directory ACL/backup protection. Plugins must not claim retry-safe writes until their business receipts are atomic with the mutation/outbox. The MCP adapter exposes the completion tool only when the caller's live catalog includes confirmable actions; the user approves through the authenticated Core UI before that tool can invoke the handler.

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

## Limites de pacote em handlers OAuth

`core.service_entitlements.limits_for_service(...)` continua disponível aos handlers Web autenticados e mantém a autorização de sessão/conta existente. Não está autorizado para handlers OAuth Assistant Action: o Core não instala identidade ou autoridade de entitlement ambient via `ContextVar`, e um `ClientContext` passado pelo plugin não substitui autenticação nem seleção de conta. A leitura falha fechadamente antes de consultar limites.

As quatro ações candidatas de associação (`servers-manager.hosting.associate_account`, `servers-manager.site.associate_account`, `sql-manager.database.associate` e `domain-watcher.domain.associate_account`) não dependem de quotas numéricas. O Core revalida diretamente a identidade/família, consentimento, scope, capability, permissões administrativas em ambas as contas, serviço, recurso, grants/targets e policy de confirmação. Se uma futura ação MCP precisar de limites, exige uma capability host-owned explícita com lease curta e não fabricável, vinculada à ação/conta/serviço, antes de voltar a disponibilizar o port.

As quatro ações candidatas de associação são `servers-manager.hosting.associate_account`, `servers-manager.site.associate_account`, `sql-manager.database.associate` e `domain-watcher.domain.associate_account`. A ação Servers Manager para database foi removida do source 1.5.17; SQL Manager é a única autoridade candidata para essa associação. Os owners reportaram verticais sintéticos para esses tipos, mas os testes de associação não ativam catálogo nem policies reais.

## Validação sintética

`tests/test_assistant_action_contracts.py` valida identidade autenticada, permissão, conta errada, recurso de terceiro, plugin desativado, ação desconhecida, schema/parametrização, confirmação em falta/expirada/reutilizada ou incompatível, revogação antes da execução, e aprovação do host. Usa fixtures artificiais; não chama OpenAI nem serviços externos.

O branch Servers Manager atual para associação é `feature/servers-manager-edge-command-01` @ `082668a057f365cc354bc9481f6cd86abf6bec17`, pacote 1.5.17. Declara apenas associação de hosting e site; a associação de database pertence ao SQL Manager. O vertical reportado pelo owner exercita confirmação Core sessão+CSRF, Registry edge/receipt, isolamento, replay após perda de resposta e revogação. Continua candidato até wheel proveniente do source exato, policy host-owned e ativação aprovada.

## Estado de implementação

| Contrato | Estado nesta branch |
|---|---|
| Campo tipado `assistant_actions`, mantendo `ai_actions` v1 | Implementado no parser/registry |
| Validação de declaração, capability, risco, escopo e parâmetros | Implementada (subset restrito) |
| Aprovação host-owned e registo no lifecycle do plugin | Implementados na composição do `PluginManager` |
| Descoberta autorizada e broker com revalidação | Ligados ao runtime Core candidato; endpoints REST consultam principal OAuth ativo, autorização, serviço e referências atuais |
| Tradução e dispatch MCP dinâmicos | Implementados no adapter via SDK MCP 2.3.0; `tools/list` consulta o catálogo por bearer e `tools/call` reencaminha ação qualificada ao Core. O candidato também acrescenta pesquisa/paginação de recursos e resolução de referências exatas. |
| Confirmação vinculada, one-shot e idempotência persistente | Ledger SQLite candidato, chave dedicada e página Core sessão+CSRF; clientes normais revalidam família/sessão/scope/conta/permissão; retries completed devolvem receipt/digest sem segundo efeito |
| Auditoria e retorno do resultado | Auditoria sanitizada e correlation IDs atravessam catálogo/chamada; resultados normalizados são devolvidos como conteúdo MCP JSON |
| Pacotes, serviços, recursos disponíveis | Core candidate revalida estado do plugin, capability, serviço e Resource Registry em cada catálogo/chamada; não está ligado ao runtime DEV |
| API REST/dispatch runtime | Implementação candidata presente; revisão Atlas e testes operacionais em falta |
| Política Superadmin por ação/conta/recurso | Extensão local não commitada a `core.resource_authorization`: allowlist host-owned por action+version, serviço e tipo; grants ligados a actor/session/client/family/conta/recurso/operação/scope, TTL curto e revogação pela família OAuth. Preflight não emite grant e autorização final é revalidada antes do handler. Testes locais de provider e fluxo Core sintético passam; revisão Atlas pendente; não publicado em DEV. Até essa revisão, nenhuma capacidade operacional Superadmin é considerada aprovada. |
| Confirmação de cliente e seleção de conta | Implementação candidata Core session+CSRF; testes locais e vertical sintético passam, mas aguarda revisão final do diff para o follow-up de replay |
| Chave/backup do ledger | Chave dedicada separada de sessão/rate-limit; rotação exige migração versionada; validar backup+restore antes de DEV |
| Plugins funcionais | Quatro associações têm handlers candidatos nos owners Servers/SQL/Domain; nenhuma está ativa. Ver [matriz consolidada](../MCP_OPERATIONAL_CAPABILITY_MATRIX.md) para os restantes plugins e respetivos bloqueios. |
| Handoff de pesquisa/launcher para assistente opcional | Especificado; por fazer |
| Chat, histórico e OpenAI | Fora desta missão |
