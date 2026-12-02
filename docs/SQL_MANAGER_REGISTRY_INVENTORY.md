# Inventário read-only do Resource Registry

**Candidato:** SQL Manager 0.7.27
**API:** Resource Registry v1, incluindo `own_services`, `resolve_service_id` e `discover(..., service_id=...)` da revisão Core candidata usada nos testes.

## Percurso

`GET /sql-manager/api/registry/databases` devolve apenas referências já registadas. A camada chama `DatabaseRegistry.from_context`, que resolve a associação ativa `sql-manager.sql` através de `context.resources.resolve_service_id`. Depois chama `context.resources.discover("database", permission="sql-manager:view", context=<contexto validado>, service_id=<serviço resolvido>, limit=100)`.

Para clientes, o contexto vem de `context.services.client_context()`. Para Superadmin, o endpoint exige o contexto que o resolver oficial `core.account_context` validou para a conta selecionada. Um `account_id` recebido na query não é usado como autoridade.

O Core restringe a descoberta à conta do contexto, tipo e serviço indicados, recursos ativos e provider ativo; revalida a permissão para cada recurso. A resposta inclui o ID opaco, nome SQL e servidor declarado nos metadados. O endpoint não obtém endpoints nem credenciais.

Este endpoint não chama o provider SQL, `list_databases`, `reconcile`, nem operações de registo, atualização ou invalidação. A listagem operacional existente continua a reconciliar o estado MariaDB; use este endpoint apenas para verificar referências já registadas. O Core pode emitir o evento de auditoria próprio da leitura e sincronizar a sua projeção de servidores, sem alterar associações SQL nem grants.

Para o percurso MCP, a ação account-scoped `sql-manager.database.inventory` usa a mesma leitura de referências existente e devolve uma coleção com os IDs canónicos opacos. O broker Core seleciona o contexto/conta OAuth e revalida o grant `sql-manager:view`; não existe parâmetro `account_id` na ação.

O SQL Manager não declara relações Resource Registry. A associação da base ao serviço está representada pelo `service_id` canónico no recurso; não se presume uma relação com recursos de outros plugins.

## Validação

`test_registry_only_inventory_is_account_and_service_scoped_without_sql_calls` usa a SQLiteResourceRegistry de teste, duas contas sintéticas e providers SQL instrumentados. Confirma listagem separada A/B, associação ao serviço esperado, recusa sem `sql-manager:view` e zero chamadas a `list_databases`.

Os testes não consultam nem confirmam qualquer conta real, incluindo a cliente Patrícia. Essa confirmação exige uma sessão e conta de teste explicitamente autorizadas no ambiente; não foi feita nesta alteração.

## Limite de compatibilidade

A assinatura `discover(..., service_id=...)` e a combinação de APIs citadas foram testadas contra a worktree Core candidata `feature/mcp-plugin-action-context` sobre `4cad3d30cf2e79f998262db95558ca7f49a70227`. Essa extensão permanece fora do checkout SQL Manager base e não foi instalada/ativada no DEV neste trabalho. Em Core sem o argumento `service_id`, o endpoint falha fechado com `resource_registry_unavailable`.
