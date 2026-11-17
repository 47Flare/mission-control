# SQL Manager — contexto explícito do Superadmin

## Contratos considerados

Esta adaptação mantém Plugin Contract v1.0 e Core API 1.1.0, com Resource Registry v1. Usa as capacidades host-owned `core.account_directory` e `core.account_context` e o contrato de Service Entitlements quando aplicável. Não altera o Core.

## Comportamento

`/sql-manager` continua a obter a conta de uma sessão cliente autenticada através do `client_context` do Core. Um parâmetro `account_id` enviado por um cliente é ignorado como fonte de identidade: a conta continua a ser a da sessão selecionada.

Uma sessão Superadmin recebe uma página de seleção que lista apenas contas ativas via `core.account_directory.list_active()`. A conta escolhida é resolvida novamente em cada pedido por `core.account_context(account_id)`. O plugin confirma a associação ativa SQL Manager através de `context.resources.own_services(context=...)`. Não constrói nem persiste `ClientContext` e não trata essa seleção como uma sessão cliente.

## Limite do Resource Registry v1

No contrato atualmente implementado, `own_services` e `resolve_service_id` aceitam o contexto administrativo explícito. As operações de recurso `discover`, `get` e `related` não aceitam esse argumento e continuam vinculadas ao `client_context` atual. Consequentemente, a página Superadmin pode validar a conta/associação, mas as rotas de operações SQL devolvem `409 superadmin_client_resource_context_unavailable`. Nenhuma ligação MariaDB ou operação SQL é executada nesse fluxo.

Não se substitui `discover/get` por acesso a SQLite, nem se usa `register` como mecanismo de leitura ou autorização. A gestão dos dados exige uma sessão de membro cliente até existir uma extensão aprovada do Registry que suporte operações de leitura com `ClientContext` explícito e revalide autorização, propriedade, serviço e recurso em cada pedido. Se essa extensão for criada, as chamadas administrativas a `core.service_entitlements.limits_for_service` terão também de receber o mesmo contexto explícito.

## Aprovação do host

Para publicar a página de seleção, a fonte `sql-manager` precisa de allowlist host-owned para:

```json
{
  "port_keys": [
    "sql-manager.sql",
    "core.service_entitlements",
    "core.account_context",
    "core.account_directory"
  ],
  "resource_read_types": ["database"],
  "resource_read_relations": []
}
```

Esta alteração não aprova as capacidades por si. Se faltar qualquer uma das duas capacidades de conta, a página falha fechadamente com HTTP 503. A seleção administrativa exige a autorização Core `admin:accounts:view`; a seleção não concede `sql-manager:view/manage/delete/admin` nem substitui grants individuais para o cliente.

## Reprodução mínima

Em sessão Superadmin autenticada, `GET /sql-manager` renderiza o seletor explícito de conta. `GET /sql-manager?account_id=<conta-ativa>` resolve o contexto e associação, mas informa `client_session_required_for_database_resources`. Um pedido a `GET /sql-manager/api/databases?account_id=<conta-ativa>` devolve `409 superadmin_client_resource_context_unavailable`, sem chamar a porta SQL. Uma conta que não conste do diretório ativo recebe 404. Uma sessão cliente continua limitada ao contexto selecionado, mesmo que envie outro `account_id` na query.

## Validação

Os testes sintéticos verificam o seletor e seleção de conta ativa, recusa de conta não listada, ausência de chamadas SQL no modo Superadmin, falha fechada sem capacidades, e isolamento da sessão cliente perante `account_id` forjado. Não foi executado teste operacional no Atlas DEV nem ligação ao MariaDB nesta alteração.
