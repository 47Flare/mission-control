# Resource Registry — inspeção administrativa do estado v1

**Extensão:** Resource Registry v1 — Administrative State Inspection v1  
**Compatibilidade:** Plugin Contract v1.0, Core API 1.1.0 e contexto administrativo de conta v1.

Esta extensão aditiva permite diagnosticar o estado efetivo de uma referência já conhecida do provider. Não altera o estado, não reativa recursos, não devolve metadata ou `external_ref`, e não substitui `discover()`/`get()` para operações funcionais.

## Chamada

Disponível na vista `context.resources` de um plugin cuja distribuição e extensão Resource Registry estejam aprovadas pelo host:

```python
account_context = context.services.plugin_ports["core.account_context"](account_id)
if account_context is None:
    raise PermissionError("account_context_unavailable")

state = context.resources.inspect_status(
    registry_resource_id,
    context=account_context,
)
if state is None:
    # ID inexistente, fora da conta selecionada, não pertencente ao provider,
    # não aprovado no scope ou sem autorização: não é distinguível.
    ...
elif state.effective_status == "unavailable":
    log_sanitized(state.reason_code)
```

O Core exige Superadmin autenticado, `ClientContext` obtido através de `core.account_context`, autorização `admin:accounts:view` revalidada pelo resolver e tipo declarado pelo manifesto do plugin. Não requer permissão declarativa nem scope de leitura cruzada novo. A consulta fica restrita à conta selecionada e a recursos cujo `provider_id` é o próprio plugin.

## Resultado

`ResourceStatus` é imutável e contém apenas:

- `id`, `type`, `provider_id`, `service_id`;
- `status` persistido (`active`, `stale`, `revoked` ou `unavailable`);
- `provider_epoch`, `current_provider_epoch`, `provider_active`;
- `plugin_active`, `service_active`;
- `effective_status` (`available` ou `unavailable`), `reason_code`;
- `last_validated_at`, `updated_at`.

Reason-codes permitidos: `resource_revoked`, `provider_missing`, `provider_inactive`, `provider_epoch_mismatch`, `resource_unavailable`, `resource_stale`, `resource_not_active`, `plugin_inactive`, `service_inactive`; `None` significa efetivamente disponível. Os timestamps são os do Registry, em UTC ISO-8601. O método não consulta nem expõe armazenamento, endpoint ou credenciais do plugin.

## Auditoria e garantias

Cada consulta autorizada ou sem resultado emite `resource.admin_status_inspected` no audit do Registry, com plugin, conta, tipo e contagem; não grava o ID consultado nem o reason-code. Negação de autorização emite `resource.admin_denied`. Cliente, contexto forjado/expirado, outra conta, ID de outro provider, tipo sem scope e plugin inativo falham fechadamente.

A leitura não chama sincronização, não modifica recursos/relações e não torna um estado operacional. Um estado `unavailable` ou época divergente continua excluído de `discover()`, `get()` e `related()` até o provider voltar a validar/registar a referência pela operação normal.

Esta extensão é uma interface Python in-process do Core; não é uma rota HTTP ou acesso à SQLite.
