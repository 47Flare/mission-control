# SQL Manager — Assistant Actions candidate 0.7.27

## Estado e contratos

Esta é uma candidata local baseada no SQL Manager 0.7.24 (`c408240`). Não foi publicada nem instalada no DEV; não altera o manifesto ativo do host.

O manifesto foi validado contra o Core candidato `feature/mission-control-mcp-operations` em `4cad3d30cf2e79f998262db95558ca7f49a70227`. Usa o contrato experimental tipado `assistant_actions`, incluindo `operation`, `oauth_scope`, `service` e `result_schema`. Não declara `confirmation_class`: a classificação efetiva pertence à política privada do host. Uma worktree Core posterior, ainda local e não publicada, sobre esse HEAD, fornece `services.assistant_action_context` durante o handler aprovado. O plugin agora exige esse contexto, confere os campos derivados pelo host e chama `authorize_permission` e `authorize` para o serviço, conta e recurso exatos antes de chegar ao serviço SQL. A integração não autoriza por si só nenhuma ação: IDs, scopes, grants e mapa de políticas continuam dependentes da aprovação host-owned.

## Ações candidatas

Todas declaram `service=sql-manager.sql`. As ações de base usam referência `database` tipada do Resource Registry. O Core fornece o recurso/candidato autorizado; o handler exige igualdade entre `database_ref` e `resource_id` e revalida conta, tipo, serviço, estado e servidor antes de consultar o provider. `database.list` devolve um registo por invocação/recurso autorizado; a descoberta e filtragem de recursos continua a cargo do Core.

| ID | Âmbito | Capability | Operação | Efeito / confirmação |
|---|---|---|---|---|
| `database.inventory` | conta ativa | `sql-manager:view` | `read` | inventário de referências registadas, sem chamada SQL |
| `database.associate` | recurso `database` + destino escolhido pelo Core | `sql-manager:manage` | `admin` | associação aditiva, confirmação administrativa Core; usa apenas capability no-arg |
| `database.list` | recurso `database` | `sql-manager:view` | `read` | leitura, sem confirmação |
| `database.detail` | recurso `database` | `sql-manager:view` | `read` | metadados, sem confirmação |
| `database.create` | conta/serviço ativo | `sql-manager:manage` | `create` | escrita, confirmação obrigatória, limite Core obrigatório |
| `user.list` | conta/serviço ativo | `sql-manager:view` | `read` | nomes limitados; Superadmin recusado por falta de inventário canónico de utilizadores |
| `database.privileges.list` | recurso `database` | `sql-manager:view` | `read` | leitura de privilégios efetivos |
| `database.privileges.set` | recurso `database` | `sql-manager:sql-write` | `update` | escrita, confirmação obrigatória |
| `database.privileges.revoke` | recurso `database` | `sql-manager:sql-write` | `update` | escrita, confirmação obrigatória |
| `database.delete` | recurso `database` | `sql-manager:delete` | `delete` | crítica, confirmação explícita do nome |
| `user.delete` | conta/serviço ativo | `sql-manager:delete` | `delete` | crítica, confirmação explícita do nome |

Para o catálogo MCP, a aprovação Core exige os scopes e grants configurados pelo host. A worktree Core candidata aplica `AssistantActionPolicy` privada por ação e versão de política; não se adiciona `confirmation_class` ao manifesto do plugin. Os testes verticais aprovam apenas `database.detail` com política `none`, em composição sintética isolada. Qualquer aprovação para o host real deve definir explicitamente as classes e scopes conforme o impacto; operações `delete` exigem a classe host `destructive`, e operações `admin` exigem `privileged`. Não há allowlist ativa nem configuração DEV neste trabalho.

| ID candidato | Scope OAuth | Recurso recebido | Risco/confirm. Core | Regra operacional do handler |
|---|---|---|---|---|
| `sql-manager.database.inventory` | `mcp:read` | conta ativa | `low` / não | Só `context.resources.discover(..., service_id=...)`; sem SQL, reconciliação ou mutação. |
| `sql-manager.database.list` | `mcp:read` | `database` | `low` / não | Uma linha para o único recurso autorizado por invocação; Core enumera/autoriza recursos. |
| `sql-manager.database.detail` | `mcp:read` | `database` | `low` / não | Só metadados básicos da referência canónica. |
| `sql-manager.user.list` | `mcp:read` | nenhum (conta) | `low` / não | Só cliente; Superadmin recusado; nomes limitados ao provider da conta. |
| `sql-manager.database.privileges.list` | `mcp:read` | `database` | `low` / não | Privilégios efetivos para um utilizador validado na base autorizada. |
| `sql-manager.database.create` | `mcp:write` | nenhum (conta) | `high` / sim | Só cliente; entitlement Core `databases` count obrigatório, quota aplicada antes do provisionamento e registo canónico. |
| `sql-manager.database.privileges.set` | `mcp:write` | `database` | `high` / sim | Só allowlist de privilégios de base; sem grants globais. |
| `sql-manager.database.privileges.revoke` | `mcp:write` | `database` | `high` / sim | Revoga utilizador/base selecionados. |
| `sql-manager.database.delete` | `mcp:delete` | `database` | `critical` / sim | Confirma nome exato; cliente apenas; Registry invalidado após sucesso SQL. |
| `sql-manager.user.delete` | `mcp:delete` | nenhum (conta) | `critical` / sim | Confirma nome exato; cliente/provider valida prefixo; sem Superadmin. |

Procedimentos reutilizados no plugin: `SqlManagerService.get_database_metadata`, `list_users`, `get_database_privileges`, `create_database`, `set_database_privileges`, `revoke_database_access`, `delete_database` e `delete_user`. As rotas Web continuam a aplicar as políticas Core e CSRF no `flare_sql_manager.__init__`; os handlers MCP reutilizam a mesma camada de serviço e acrescentam a validação de contexto/recurso recebida do broker. As ações resource-scoped aceitam exatamente uma referência `database`; não há parâmetros de conta/servidor, lista de referências cruzadas ou operação cross-account.

As ações reutilizam `SqlManagerService`, a camada usada pelas rotas Web. Não recebem `account_id`, servidor, host, credenciais ou identidade como autoridade nos argumentos. A quota de `database.create` é lida através de `core.service_entitlements.limits_for_service("sql-manager.sql", permission="sql-manager:view")`, disponível no contexto OAuth request-scoped do Core em 4cad3d3. A capability da ação e o permission usado na consulta de limites são autorizações distintas; ambos têm de estar aprovados. Sem limite `count` válido, a criação falha fechada. O limite do provider também é aplicado e a criação passa pelo lock de provisionamento do provider.

A criação de utilizadores SQL, definição/rotação de passwords e apresentação de passwords não estão expostas como Assistant Actions. Também não se expõem SQL arbitrário, phpMyAdmin/Gateway, credenciais, endpoints, configuração SSH, operações sem provider suportado, nem operações envolvendo múltiplas contas. Os schemas/resultados não contêm campos de password, secret, token, credencial ou autoridade de conta.

## Writes, recibos e aprovação do host

Cada ação de escrita exige que o adapter exponha `execute_assistant_action_once(idempotency_key, action_id, resource_id, request_hash, operation)`. O hash SHA-256 cobre ação, resource ref e parâmetros canónicos. O recibo tem de rejeitar uma chave reutilizada com payload diferente e devolver exatamente `{result, replayed}` para uma repetição idêntica. Sem esse método, o handler recusa antes de chamar SQL (`sql_action_receipt_unavailable`). O adapter MariaDB real não implementa o protocolo; **nenhuma das cinco ações de escrita deve ser aprovada no host**.

### Porque não existe atomicidade MariaDB + Core/plugin store

Isto não pode ser implementado corretamente como uma transação genérica do plugin sobre o adapter atual:

- As operações SQL Manager são `CREATE/DROP DATABASE`, `CREATE/DROP USER`, `GRANT` e `REVOKE`. A documentação MariaDB classifica-as como operações que causam commit implícito; uma transação InnoDB não as consegue reverter. [Lista oficial de comandos que causam commit implícito](https://mariadb.com/docs/server/reference/sql-statements/transactions/sql-statements-that-cause-an-implicit-commit).
- O `_provision_lock()` atual usa `GET_LOCK` para serializar quota/provisionamento; esse lock não torna DDL/DCL transacional.
- O `PluginStorage.transaction()` do Core é SQLite do plugin e não participa na ligação MariaDB. O ledger de Assistant Actions do Core também grava a claim antes do handler, numa store separada.
- `context.services.audit.emit(event, fields, *, context=None)` é uma emissão ao Core, não uma escrita no mesmo commit MariaDB; não há contrato que permita ao plugin enfileirar esse evento na transação SQL.
- A API `services.assistant_action_context` da worktree Core candidata é contexto de identidade/autorização, não uma fachada de execução atómica nem unidade de trabalho para providers. A árvore Core com esta extensão permanece local e não publicada; o teste vertical compõe-a explicitamente apenas para validar o contrato candidato.

Logo, não se deve anunciar “exactly once” nem rollback de writes MariaDB. Mesmo um recibo SQLite anterior/posterior deixa uma janela de falha entre a mutação MariaDB e a gravação do resultado. A ação pode terminar em estado incerto e requer reconciliação; retry automático pode duplicar ou contrariar a operação original.

### Fachada comum necessária

O Core/host precisa publicar e aprovar uma fachada de operação para providers, distinta do `PluginActionContext` de autorização. Contrato mínimo proposto para discussão (não implementado nem assumido como API atual):

1. Receber `operation_id` do ledger Core, `action_id/version`, conta/serviço/resource canónicos, `request_hash` e correlation ID; nunca receber segredo MCP.
2. Fazer claim durável por `(provider, operation_id)`, recusar hash diferente, bloquear concorrência e permitir replay idempotente apenas quando o resultado estiver confirmado.
3. Executar uma operação nomeada no provider, guardar intent antes do efeito e permitir reconciliação por estado observável do MariaDB.
4. Persistir resultado/outbox sanitizada e expor estados explícitos `completed`, `failed` e `uncertain`; não repetir automaticamente `uncertain`.
5. Propagar correlation ID para `context.services.audit` e manter confirmação/revalidação Core imediatamente antes do provider.

Como MariaDB não permite transacionar estes DDL/DCL com uma store externa, essa fachada só pode oferecer um protocolo durável de intent, idempotência e reconciliação/compensação específica por operação, ou usar um provider que ofereça uma transação comum. Não pode prometer atomicidade física distribuída onde ela não existe. O host tem de definir retenção, limpeza, estados de reconciliação e responsabilidade do operador antes de habilitar writes.

Antes de aprovar leituras: aprovar individualmente os IDs necessários, serviço e scopes OAuth; garantir que a política Core aplica membership/grants para clientes e Resource Authorization family-bound por conta/recurso/operação para Superadmin. O papel Superadmin por si só não concede acesso. O plugin repete a validação do Registry e do mapeamento confiável do servidor. Operações destrutivas (`database.delete`, `user.delete`) continuam indisponíveis para Superadmin neste candidate, porque os contratos atuais do plugin não suportam escrita administrativa no Registry.

O Core mantém ledger/idempotência de invocações e auditoria. O plugin emite os eventos SQL pelo `context.services.audit` e torna falhas de auditoria obrigatória visíveis. Não cria base de logs/outbox paralela. A aprovação host deve começar vazia; só leituras podem ser consideradas após revisão dos grants/scopes e do fluxo Core. O ledger Core não substitui o recibo de negócio do provider e as ações de escrita não podem ser aprovadas enquanto o adapter real não disponibilizar a fachada de operação/reconciliação acordada.

## Validação local

`tests/test_sql_manager_assistant_actions.py` usa exclusivamente um provider sintético em memória. Verifica isolamento A/B, referências canónicas, Registry/servidor, leituras, quotas OAuth-aware, confirmação, replay com a mesma chave, conflito de payload, concorrência (um único efeito), rollback sintético, quarentena de efeito parcial/incerto sem retry, falha fechada quando falta protocolo de recibo, registo dos dez handlers e schemas sem segredos. A transação sintética é uma fixture de teste; não representa garantia do provider MariaDB.

Contra a worktree Core `feature/mcp-patricia-core-lookup`, os testes SQL passaram 22/22 e o vertical OAuth/PluginManager passou 5/5 sem skips. O vertical cobre inventário A/B sem provider SQL, leitura de recurso autorizada, criação sintética com confirmação/CSRF, e associação aditiva multi-target: o Superadmin seleciona A, confirma B via Core, o handler recebe apenas a capability no-arg, o Registry grava e resolve o recibo, e a mesma referência fica visível em A (proprietária) e B (destino). A associação não chama o provider SQL nem altera dados da base. O Core passou ainda o teste de recibo Registry após crash e o teste do coordenador que reconcilia sem redispatch. Estes resultados usam apenas contas, serviços e recurso sintéticos; não houve ligação a MariaDB, Gateway, CTs ou Core DEV.

A ação `database.inventory` devolve exclusivamente recursos `database` já descobertos para a conta/contexto OAuth ativo e o serviço SQL Manager resolvido pelo Core. O plugin não enumera tipos de site: o SQL Manager não declara nem fornece esse tipo de recurso.

`database.associate` é agora uma declaração candidata local. A única entrada é `database_ref`, validada pelo Core como referência de recurso `database` e igual ao recurso da ação. O handler aceita somente o capability `resource_account_edge_command` injetado pelo Core, não recebe nem inspeciona IDs de comando, digest ou targets, e chama `apply()` sem argumentos. O Core só compõe essa capability depois de autorizar e fixar os alvos imutáveis. Não aceita IDs de conta, serviço ou relação como parâmetros, não chama o provider SQL e não altera a conta proprietária nem o conteúdo da base. A repetição/recibo e a validação da relação pertencem ao Core Registry.

A ação `database.associate` declara `risk=critical`, exigido pelo Core para classificar a confirmação multi-target como `privileged`. A fixture host-owned do vertical usa o binding exato para `sql-manager.database.associate` v1.0.0, revisão `sql-assoc-policy-v2` e relation type `sql-manager.database-account-association.v1`. Este teste verifica o caminho quando essa policy está configurada; não aprova a relação para qualquer host/runtime. A relation type e a política host-owned continuam pendentes de revisão/aprovação operacional. Sem esse binding e o grant multi-target, a ação deve permanecer escondida/indisponível. Não foi ativada, publicada nem instalada em DEV; não houve acesso a recursos reais.
