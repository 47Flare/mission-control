# Contexto efémero de ação do plugin v1

**Versão:** `ASSISTANT_ACTION_CONTEXT_CONTRACT_VERSION = "1.0.0"`  
**Estado:** extensão experimental, aditiva e host-minted. Não altera o Plugin Contract v1.0 nem o Core API 1.1.0.

## Objetivo e fronteira

Um handler pode precisar de repetir a autorização Core imediatamente antes do seu efeito de negócio. Para esse caso, o broker pode passar `assistant_action_context` como argumento nomeado ao handler. O plugin tem de declarar explicitamente esse parâmetro. Handlers sem esse parâmetro mantêm os argumentos e o comportamento anteriores; `**kwargs` por si só não opta pela extensão.

O contexto pertence a uma única invocação. Não é um serviço persistente, não é uma seleção de identidade e não é uma nova autoridade de autorização. O Core continua a usar o mesmo principal, `ClientContext`, autorização, políticas, Registry e ledger já usados pelo broker. O contexto só repete a decisão para a action e referências que já estão vinculadas à chamada.

## API

O contrato tipado está em `core.contracts.AssistantActionContext`:

- `plugin_id`, `action_id`, `action_version`, `capability` e `scope` identificam a action já registada;
- `client`, `service_key`, `resource_type`, `resource_id` e `resource_refs` descrevem o contexto já autorizado pelo Core;
- `require_current()` devolve `True` se a mesma identidade, família OAuth/sessão, conta, contexto, action, autorização, referências de recurso e policy de confirmação continuarem válidos; caso contrário lança `ActionDenied`.

Os valores não podem ser definidos pelo plugin. `resource_refs` é uma sequência imutável de pares `(resource_type, resource_id)` derivados dos parâmetros validados e/ou do binding Core. Os identificadores de conta e recurso são dados internos do handler: não os incluir em resultado MCP, mensagem de erro ou auditoria.

`service_key` é a chave canónica declarada pela action e vinculada à policy. O contexto não expõe `service_id` interno. Um handler que precise desse identificador para verificar uma associação persistida tem de o resolver pelo port Core/Registry já autorizado para o `client` e `service_key`, durante a lease, e negar se o port não estiver disponível ou se a associação não coincidir. `require_current()` revalida a action, o client e a disponibilidade/grant do serviço; não converte uma chave de catálogo numa identidade de serviço fabricável pelo plugin.

Exemplo:

```python
def update_handler(parameters, *, assistant_action_context, **kwargs):
    assistant_action_context.require_current()
    # O plugin continua a validar propriedade e estado de negócio antes do efeito.
    return perform_scoped_update(parameters)
```

O contexto não fornece `AuthorizationService`, callback arbitrário, acesso à base de dados ou escolha de conta. Não usar `require_current()` para substituir validação funcional, entitlements do serviço, recibos idempotentes ou confirmação Core.

## Lease e falha segura

O broker só injeta a extensão se houver um `handler_context_scope` Core ativo. Se o handler declarar o argumento e a composição não fornecer esse scope, a chamada falha fechada antes do handler. O contexto é invalidado no `finally`, tanto no sucesso como em exceção; cópias de `contextvars`, referências retidas e chamadas posteriores a `require_current()` ou aos campos públicos são recusadas. Não reter o objeto, não o guardar em `PluginServices`, não iniciar trabalho assíncrono que sobreviva ao handler e não o passar a outro pedido.

Actions de relação cross-account do Resource Registry não recebem este contexto nem targets/IDs privados. Usam exclusivamente a capability Edge Core-owned, sem argumentos, `resource_account_edge_command.apply()`, ligada à claim existente.

## Compatibilidade e testes

A extensão é opcional. Ausência do argumento explícito preserva handlers antigos. O teste de runtime cobre contexto exato, revalidação após revogação, lease expirada após retorno e exceção, `copy_context()` e composição sem scope. O teste OAuth/PluginManager cobre a mesma lease dentro da composição real Core e garante que identidade/contexto do pedido regressam ao estado normal depois do handler.

Plugins executam in-process e são código confiável aprovado pelo host; esta API não é uma sandbox contra um plugin malicioso. A aprovação de catálogo e a autorização live continuam decisões distintas.
