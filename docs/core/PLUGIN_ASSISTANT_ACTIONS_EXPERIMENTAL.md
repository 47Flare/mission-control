# Ações para assistentes — contrato experimental

**Estado:** a branch remota `feature/mission-control-mcp-operations` contém o commit `5df1821`, que adiciona grants Superadmin OAuth-family-bound em `core.resource_authorization`; a extensão continua candidata e não está publicada em DEV. A implementação separa preflight sem autoridade de execução, leituras com preflight live por pedido e sem grant persistente, confirmação Core sessão+CSRF para operações mutáveis, e grant final revalidado antes do handler. A seleção de conta permanece server-held e limitada ao consentimento OAuth. Não existem scopes de escrita publicados em DEV. Um candidato local separado, `feature/mcp-service-entitlements-oauth`, acrescenta acesso OAuth-aware, read-only, aos limites quantitativos do `core.service_entitlements`; ainda não está integrado na branch principal do MCP nem publicado.

Este contrato é uma extensão opcional do SDK de plugins v1.0. Os campos legados `ai_actions` continuam a aceitar strings e mantêm o significado de metadata descritiva. Um manifesto v1 que não declare `assistant_actions` continua válido. Não existe dependência da OpenAI no Core.

## Autoridade e descoberta

O assistente atua sempre em nome da identidade autenticada. O utilizador e o contexto são obtidos pelo host; não são escolhidos por parâmetros do modelo. Em OAuth com várias contas, o utilizador escolhe o contexto na página Core `/dashboard/assistant-actions/account-context`, protegida por sessão e CSRF. A escolha persiste cifrada e ligada à família/client/actor/versão de sessão; cada pedido revalida consentimento, família, conta ativa e permissões. O catálogo MCP não devolve IDs nem enumera contas/recursos. A composição do host controla quais os plugins confiáveis que podem publicar catálogo dinâmico; declarar uma ação no manifesto nunca concede a permissão Core.

O broker só considera ações registadas por um plugin ativo, aprovadas pelo host e com serviço/pacote operacional. A decisão de autorização do Core verifica identidade, associação, conta ativa, grants/denies, pacote, serviço e estado atual. Referências de recursos são verificadas na execução; IDs de recursos não entram no catálogo visível ao modelo. A autorização é repetida imediatamente antes de cada execução.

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

## Limites de pacote em handlers OAuth (candidato local)

O port `core.service_entitlements.limits_for_service(...)` permanece inalterado para handlers Web: usa a identidade e o contexto de sessão existentes. Para uma chamada OAuth Assistant Action, o Core instala um contexto interno request-scoped apenas durante a execução do handler registado. Esse contexto fica ligado ao plugin, ação, `service_key`, permission e `ClientContext` que o broker derivou da família OAuth ativa e da conta selecionada no Core; o plugin e o modelo não conseguem escolher estes valores através dos parâmetros da ação.

Quando o handler lê os limites pelo port já aprovado, o Core exige correspondência exata do plugin, ação, serviço e `ClientContext` com o contexto interno da ação. Em seguida revalida a autorização completa da ação (família e consentimento, conta selecionada, permission da ação, associação do serviço, grant de recurso Superadmin quando aplicável e estado do plugin) e autoriza separadamente, através da mesma autoridade Core, o permission indicado na chamada `limits_for_service`. Esse segundo permission tem de estar declarado na allowlist do plugin; a capability da ação não o concede implicitamente. Só depois consulta a mesma `AdministrationStore` de limites ativos do pacote. A identidade de browser não é fabricada e a leitura não cria grants.

O resultado continua a ser informação de limite; o handler do plugin continua responsável por comparar o consumo e aplicar o limite no serviço. Se o port não estiver aprovado, o plugin não declarar o permission solicitado, ou qualquer uma das autorizações independentes falhar, a leitura falha fechadamente. A camada MCP não duplica regras de quotas nem interpreta limites para permitir uma mutação.

Validação local do candidato: testes cobrem chamada de handler OAuth para o port sem sessão browser, conta/serviço válidos com permissions independentes para a ação e para os limites, contexto B recusado, revogação de cada permission, serviço ou família entre a autorização inicial e a leitura, e compatibilidade da via de sessão. A implementação está numa worktree/branch separada, ainda por integração.

## Validação sintética

`tests/test_assistant_action_contracts.py` valida identidade autenticada, permissão, conta errada, recurso de terceiro, plugin desativado, ação desconhecida, schema/parametrização, confirmação em falta/expirada/reutilizada ou incompatível, revogação antes da execução, e aprovação do host. Usa fixtures artificiais; não chama OpenAI nem serviços externos.

Na branch independente do Servers Manager `feature/servers-manager-assistant-actions` @ `2df22a3`, há quatro handlers candidatos de leitura (`inventory.summary`, `inventory.search`, `resource.get`, `resource.relationships`) e handlers candidatos para criar, atualizar, arquivar e associar recursos. O teste vertical usa o PluginManager, o bridge MCP SDK e um InventoryStore SQLite descartável: catálogo→chamada→confirmação Core sessão+CSRF→handler→receipt/auditoria/outbox. Retry devolve receipt/digest sem segundo efeito; a atomicidade da mutação e outbox é implementada no plugin candidate. O conjunto passou 24 testes e o vertical 1/1 contra a Core worktree. O commit do plugin ainda não foi integrado nem publicado.

## Estado de implementação

| Contrato | Estado nesta branch |
|---|---|
| Campo tipado `assistant_actions`, mantendo `ai_actions` v1 | Implementado no parser/registry |
| Validação de declaração, capability, risco, escopo e parâmetros | Implementada (subset restrito) |
| Aprovação host-owned e registo no lifecycle do plugin | Implementados na composição do `PluginManager` |
| Descoberta autorizada e broker com revalidação | Ligados ao runtime Core candidato; endpoints REST consultam principal OAuth ativo, autorização, serviço e referências atuais |
| Tradução e dispatch MCP dinâmicos | Implementados no adapter via SDK MCP 2.3.0; `tools/list` consulta o catálogo por bearer e `tools/call` reencaminha ação qualificada ao Core |
| Confirmação vinculada, one-shot e idempotência persistente | Ledger SQLite candidato, chave dedicada e página Core sessão+CSRF; clientes normais revalidam família/sessão/scope/conta/permissão; retries completed devolvem receipt/digest sem segundo efeito |
| Auditoria e retorno do resultado | Auditoria sanitizada e correlation IDs atravessam catálogo/chamada; resultados normalizados são devolvidos como conteúdo MCP JSON |
| Pacotes, serviços, recursos disponíveis | Core candidate revalida estado do plugin, capability, serviço e Resource Registry em cada catálogo/chamada; não está ligado ao runtime DEV |
| API REST/dispatch runtime | Implementação candidata presente; revisão Atlas e testes operacionais em falta |
| Política Superadmin por ação/conta/recurso | Extensão local não commitada a `core.resource_authorization`: allowlist host-owned por action+version, serviço e tipo; grants ligados a actor/session/client/family/conta/recurso/operação/scope, TTL curto e revogação pela família OAuth. Preflight não emite grant e autorização final é revalidada antes do handler. Testes locais de provider e fluxo Core sintético passam; revisão Atlas pendente; não publicado em DEV. Até essa revisão, nenhuma capacidade operacional Superadmin é considerada aprovada. |
| Confirmação de cliente e seleção de conta | Implementação candidata Core session+CSRF; testes locais e vertical sintético passam, mas aguarda revisão final do diff para o follow-up de replay |
| Chave/backup do ledger | Chave dedicada separada de sessão/rate-limit; rotação exige migração versionada; validar backup+restore antes de DEV |
| Plugins funcionais | Servers Manager tem handlers candidatos e vertical sintético local; outros plugins ainda têm de declarar/implementar ações próprias. Nenhum foi ativado no runtime |
| Handoff de pesquisa/launcher para assistente opcional | Especificado; por fazer |
| Chat, histórico e OpenAI | Fora desta missão |
