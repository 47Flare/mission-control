# SQL Manager — Assistant Actions candidate 0.7.25

## Estado e contratos

Esta é uma candidata local baseada no SQL Manager 0.7.24 (`c408240`). Não foi publicada nem instalada no DEV; não altera o manifesto ativo do host.

O manifesto foi validado contra o Core candidato `feature/mission-control-mcp-operations` em `4cad3d30cf2e79f998262db95558ca7f49a70227`. Usa o contrato experimental tipado `assistant_actions`, incluindo `operation`, `oauth_scope`, `service` e `result_schema`. Não declara `confirmation_class`. O Core controla aprovação dos IDs, scopes OAuth, confirmação e revalidação em cada invocação.

## Ações candidatas

Todas declaram `service=sql-manager.sql`. As ações de base usam referência `database` tipada do Resource Registry. O Core fornece o recurso/candidato autorizado; o handler exige igualdade entre `database_ref` e `resource_id` e revalida conta, tipo, serviço, estado e servidor antes de consultar o provider. `database.list` devolve um registo por invocação/recurso autorizado; a descoberta e filtragem de recursos continua a cargo do Core.

| ID | Âmbito | Capability | Operação | Efeito / confirmação |
|---|---|---|---|---|
| `database.list` | recurso `database` | `sql-manager:view` | `read` | leitura, sem confirmação |
| `database.detail` | recurso `database` | `sql-manager:view` | `read` | metadados, sem confirmação |
| `database.create` | conta/serviço ativo | `sql-manager:manage` | `create` | escrita, confirmação obrigatória, limite Core obrigatório |
| `user.list` | conta/serviço ativo | `sql-manager:view` | `read` | nomes limitados; Superadmin recusado por falta de inventário canónico de utilizadores |
| `database.privileges.list` | recurso `database` | `sql-manager:view` | `read` | leitura de privilégios efetivos |
| `database.privileges.set` | recurso `database` | `sql-manager:sql-write` | `update` | escrita, confirmação obrigatória |
| `database.privileges.revoke` | recurso `database` | `sql-manager:sql-write` | `update` | escrita, confirmação obrigatória |
| `database.delete` | recurso `database` | `sql-manager:delete` | `delete` | crítica, confirmação explícita do nome |
| `user.delete` | conta/serviço ativo | `sql-manager:delete` | `delete` | crítica, confirmação explícita do nome |

As ações reutilizam `SqlManagerService`, a camada usada pelas rotas Web. Não recebem `account_id`, servidor, host, credenciais ou identidade como autoridade nos argumentos. A quota de `database.create` é lida através de `core.service_entitlements.limits_for_service("sql-manager.sql", permission="sql-manager:view")`, disponível no contexto OAuth request-scoped do Core em 4cad3d3. A capability da ação e o permission usado na consulta de limites são autorizações distintas; ambos têm de estar aprovados. Sem limite `count` válido, a criação falha fechada. O limite do provider também é aplicado e a criação passa pelo lock de provisionamento do provider.

A criação de utilizadores SQL, definição/rotação de passwords e apresentação de passwords não estão expostas como Assistant Actions. Os schemas/resultados não contêm campos de password, secret, token, credencial ou autoridade de conta.

## Writes, recibos e aprovação do host

Cada ação de escrita exige que o adapter exponha `execute_assistant_action_once(idempotency_key, action_id, resource_id, operation)`. O método deve gravar o recibo de negócio/outbox e a mutação numa unidade atómica, devolver exatamente `{result, replayed}`, e nunca repetir uma operação ambígua automaticamente. Sem esse método, o handler recusa antes de chamar SQL (`sql_action_receipt_unavailable`). O adapter MariaDB atual não implementa esse protocolo; portanto, **não aprovar no host nenhuma das cinco ações de escrita**. O adapter sintético dos testes demonstra replay único e rollback, mas não prova atomicidade MariaDB/Registry nem é utilizável fora dos testes.

Antes de aprovar leituras: aprovar individualmente os IDs necessários, serviço e scopes OAuth; garantir que a política Core aplica membership/grants para clientes e Resource Authorization family-bound por conta/recurso/operação para Superadmin. O papel Superadmin por si só não concede acesso. O plugin repete a validação do Registry e do mapeamento confiável do servidor. Operações destrutivas (`database.delete`, `user.delete`) continuam indisponíveis para Superadmin neste candidate, porque os contratos atuais do plugin não suportam escrita administrativa no Registry.

O Core mantém ledger/idempotência de invocações e auditoria. O plugin emite os eventos SQL pelo `context.services.audit` e torna falhas de auditoria obrigatória visíveis. Não cria base de logs/outbox paralela. O ledger Core não substitui o recibo de negócio do provider.

## Validação local

`tests/test_sql_manager_assistant_actions.py` usa exclusivamente um provider sintético em memória. Verifica isolamento A/B, referências canónicas, Registry/servidor, leituras, quotas OAuth-aware, confirmações, replay, outbox sintética, rollback, falha fechada quando falta protocolo de recibo, registo dos nove handlers e schemas sem segredos.

O parser oficial `manifest_from_mapping` e o contrato de entitlements foram consultados na revisão Core indicada acima. Não houve ligação a MariaDB, Gateway, CTs ou Core DEV. Esta documentação não declara aprovação do host, integração MCP executada, garantia transacional com MariaDB real, publicação ou funcionamento real do phpMyAdmin.
