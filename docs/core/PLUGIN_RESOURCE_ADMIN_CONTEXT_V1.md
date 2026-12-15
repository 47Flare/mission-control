# Resource Registry — leituras com contexto administrativo de conta

**Extensão:** Resource Registry v1 — Administrative Read Context v1  
**Compatibilidade base:** Plugin Contract v1.0, Core API 1.1.0 e Resource Registry v1. Não altera o schema do manifesto nem a SQLite do Registry.

Esta extensão acrescenta o parâmetro opcional `context` aos métodos de leitura do SDK. As chamadas atuais de clientes, sem esse parâmetro, mantêm o comportamento. A extensão não cria acesso global, não altera escritas do Registry e não dá aos plugins uma sessão de cliente.

## Pré-requisitos do host

O host tem de aprovar `core.account_context` na allowlist da distribuição e aprovar os tipos/relações de leitura em `PluginSource.resource_read_types` e `resource_read_relations`. A permissão não pode ser autoaprovada pelo manifesto. A conta selecionada tem de estar ativa e o Superadmin tem de passar a autorização Core `admin:accounts:view`.

O plugin deve continuar a declarar no manifesto a permissão funcional usada na chamada. Esta permissão tem de pertencer ao plugin; serve para validar a intenção e a configuração do plugin. Para a operação administrativa, a autorização efetiva é `admin:accounts:view` sobre a conta selecionada, revalidada pelo Core. O âmbito continua limitado aos tipos/relações aprovados pelo host, aos serviços ativos e aos recursos ativos visíveis nessa conta.

## Utilização pelo plugin

O plugin resolve o contexto em cada pedido administrativo e passa o objeto devolvido pelo Core. Não cria `ClientContext`, não persiste o contexto e não passa apenas um `account_id` para as operações do Registry.

```python
account_context = context.services.plugin_ports["core.account_context"](account_id)
if account_context is None:
    raise PermissionError("account_context_unavailable")

databases = context.resources.discover(
    "database", permission="sql-manager:view", context=account_context)
database = context.resources.get(
    resource_id, permission="sql-manager:view", context=account_context)
related = context.resources.related(
    resource_id, "<relation_type_aprovado_pelo_host>",
    permission="sql-manager:view", context=account_context)
services = context.resources.discover_services(
    "database", permission="sql-manager:view", context=account_context)

limits = context.services.plugin_ports["core.service_entitlements"].limits_for_service(
    "sql-manager.sql", permission="sql-manager:view", context=account_context)
```

`core.service_entitlements.limits_for_service(..., context=...)` já aceita este mesmo contexto validado. Em cada chamada, confirma novamente a identidade atual, o contexto administrativo, a associação ativa do serviço e a permissão declarada/autorizada.

## Revalidação e isolamento

Para cada leitura administrativa, o Core:

1. Confirma a identidade autenticada como Superadmin e a permissão declarada pelo plugin.
2. Re-resolve o `ClientContext` através do resolver host-approved `core.account_context` e compara o resultado com o objeto recebido.
3. Revalida o contexto administrativo antes de autorizar cada recurso ou serviço devolvido.
4. Consulta apenas a conta do contexto validado.
5. Aplica o scope de tipos/relações do host, estado ativo do provider, época atual, serviço ativo e estado do recurso.
6. Regista a leitura administrativa no audit do Registry.

Conta inexistente/inativa, contexto fabricado, expirado ou de outra conta, falta de autorização, plugin desativado ou serviço/provider indisponível falham fechadamente. `get` devolve `None` para recurso inexistente, inativo, sem scope ou pertencente a outra conta. `discover` e `related` não revelam recursos de outra conta.

Clientes continuam vinculados ao contexto Core da sessão. Sem `context`, as chamadas preservam o comportamento anterior e revalidam os grants/denies normais por recurso. Se um cliente passar um contexto, este só é aceite quando coincide exatamente com o contexto selecionado pela sua sessão; não pode usar `core.account_context` para mudar de conta.

Este contrato continua a descrever exclusivamente as leituras administrativas. Não autoriza, por si só, `register`, `update`, `invalidate`, `relate` ou `unrelate`, não altera associações, não cria grants e não permite consultar todas as contas. Uma escrita Superadmin, quando necessária, é uma capability separada do Resource Registry: `register_admin()` cria apenas uma referência do próprio plugin na conta/serviço ativos depois de revalidar contexto, permissão funcional declarada e autorização Core; `invalidate_admin()` só revoga essa referência. Esses métodos não alargam os métodos de escrita do contexto cliente e são descritos em `PLUGIN_RESOURCE_DISCOVERY.md`.

## Assinaturas Python

```python
discover(resource_type, *, permission, context=None)
get(resource_id, *, permission, context=None)
related(resource_id, relation_type, *, permission, context=None)
discover_services(resource_type, *, permission, context=None)
```

`context` é `ClientContext | None`. Para Superadmin é obrigatório e tem de ser o valor devolvido pelo resolver autorizado na mesma requisição. Para clientes, omitir é o caminho recomendado.

## Auditoria

Leituras administrativas bem-sucedidas ou sem resultados ficam em `core_resource_audit` como `resource.admin_discovered`, com plugin, conta, tipo/serviço e contagem. Contexto administrativo ausente ou inválido fica como `resource.admin_denied`, sem confiar no identificador fornecido para preencher a conta. O Registry não grava `external_ref` nem os dados operacionais do plugin nesses eventos.

## Testes e limites

Os testes `tests/test_core_resource_registry.py`, `tests/test_service_entitlements.py` e `tests/test_core_account_context.py` cobrem seleção e troca entre contas, isolamento A/B, contexto forjado/expirado, cliente a tentar mudar de conta, scopes, serviço/provider/recurso revogado, plugin desativado, grants/denies, auditoria e compatibilidade das chamadas sem `context`.

O Registry continua uma API Python in-process. Esta extensão não é uma API REST nem um sandbox contra código Python malicioso. O plugin continua responsável por validar novamente propriedade e limites do recurso antes de qualquer efeito operacional.
