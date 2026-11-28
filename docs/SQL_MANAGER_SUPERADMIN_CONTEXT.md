# SQL Manager — contexto Superadmin (0.6.3)

## Contratos utilizados

- Plugin Contract v1.0 / Core API 1.1.0.
- Resource Registry v1 e Administrative Read Context v1.
- Plugin Host Capabilities v1: `core.account_context` e `core.account_directory`.
- Service Entitlements com contexto administrativo.

As assinaturas do Registry usadas são `discover(resource_type, *, permission, context=None)`,
`get(resource_id, *, permission, context=None)`, `related(resource_id, relation_type, *, permission, context=None)` e
`discover_services(resource_type, *, permission, context=None)`. `own_services` e `resolve_service_id` recebem
`permission` e `context` opcionais; a consulta a entitlements usa
`limits_for_service(service_key, *, permission, context=None)`. O contexto é resolvido de novo através de
`core.account_context(account_id)` para cada pedido e nunca é guardado pelo plugin.

## Comportamento

Clientes mantêm o caminho existente sem `context=`. Para Superadmin, o seletor lista contas ativas através de
`core.account_directory.list_active()`, resolve a conta escolhida pelo Core, confirma a associação ativa
`sql-manager.sql`, e usa o contexto validado em consultas de serviço, entitlements e leituras do Registry.
O identificador recebido do browser é só uma chave de resolução; nunca prova autorização. A conta e o contexto
são validados novamente a cada pedido e a seleção A/B não é persistida.

O Superadmin pode consultar recursos `database` em `/sql-manager/api/admin/databases?account_id=<id>`.
Cada linha fica limitada à conta escolhida pelo Core e aos scopes que o host aprovou. Antes de uma operação SQL,
o plugin continua a validar a pertença ao serviço, servidor e recurso.

## Limite de autorização

Administrative Read Context v1 só permite `discover`, `get`, `related` e `discover_services`; não permite
`register`, `update`, `invalidate`, `relate` ou `unrelate`. Por isso, o SQL Manager não reconcilia metadados
nem executa escrita SQL em nome de Superadmin através deste caminho. Rotas de mutação devolvem 403 antes de
aceder à porta SQL. A gestão operacional continua a exigir uma sessão cliente com as permissões SQL normais.

Não se infere acesso ao SQL a partir de `admin:accounts:view`, nem se substitui o modelo de autorização SQL.

## Aprovação do host

Adicionar, na allowlist privada da fonte `sql-manager`, sem alterar o manifesto para tentar autoaprovar:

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

Sem `core.account_context`, `core.account_directory`, o scope `database`, o serviço ativo ou autorização
`admin:accounts:view`, a consulta administrativa falha fechadamente. A extensão administrativa de leitura não
concede autorização de escrita no Registry nem operações MariaDB.

## MC-SQL-UX-01 — estado administrativo (0.7.15)

A página `/sql-manager` não assume uma conta por omissão. O Superadmin escolhe explicitamente um cliente; o plugin
resolve de novo o contexto através de `core.account_context`, valida a associação ativa `sql-manager.sql` e lista
apenas recursos `database` do serviço/conta escolhidos através de `context.resources`. Esta página é de consulta
do Registry: não abre uma ligação MariaDB nem apresenta formulários de mutação ou lançamento phpMyAdmin.

As operações Superadmin de SQL e Gateway continuam a falhar fechadamente. As operações e APIs atuais do Core não
fornecem uma autorização administrativa operacional, granular por serviço/recurso e revalidada a cada pedido.
O `LegacyAuthorization` aceitar uma permissão canónica para papel Superadmin não constitui grant explícito por
conta, e `core.account_context` apenas valida `admin:accounts:view`. O Resource Registry Administrative Read
Context v1 permite descoberta/leitura; não deve ser interpretado como autorização SQL ou de escrita. O phpMyAdmin
continua visível apenas no percurso de cliente com grants SQL efetivos e autorização Gateway.

### Capacidade host-owned necessária

Antes de desbloquear mutações ou phpMyAdmin para Superadmin, o Atlas terá de aprovar uma capacidade genérica que:

- derive o ator da sessão autenticada e valide novamente a conta ativa selecionada;
- emita decisão explícita para a permissão/plugin, associação ativa ao serviço, recurso/servidor e operação pedida;
- aplique grants/deny administrativos aprovados, sem conceder autorização apenas pelo papel ou pelo ID de conta;
- registe ator, conta, recurso, operação, resultado e revisão em auditoria sanitizada;
- seja chamada pelo plugin em cada operação e pelo Gateway em cada lançamento/renovação/revalidação de sessão;
- permita revogação imediata do acesso HTTP e expiração/revogação das credenciais SQL limitadas;
- mantenha CSRF e os privilégios SQL efetivos da base selecionada.

Não se propõe nem se ativa uma permissão/scope concreto nesta branch. O nome e a política do grant têm de ser
definidos pelo proprietário do Core, para não criar um scope local não aprovado. Com uma decisão positiva host-owned,
o plugin pode usar o `service_id` resolvido para o contexto selecionado e atualizar os recursos que fornece; não é
necessário consultar a SQLite do Core nem de outros plugins.

### Conta sintética de auditoria

O relatório de auditoria Core DEV de 13-11-2026 classifica os registos `Atlas Admin Audit … 20261113` como dados
sintéticos de QA, pendentes, sem convite e sem grants. Não foi possível verificar pela porta pública do diretório
se `Atlas Admin Audit Account 20261113` tem atualmente associação SQL ativa ou dependências: `list_active()` só
expõe ID/nome das contas ativas. A conta não é pré-selecionada (o seletor começa vazio) e não é eliminada nem
ocultada por nome. A inclusão ou exclusão do inventário deve seguir estado/associações consultados por APIs
administrativas oficiais, não uma regra especial no plugin.

### Interface e regressões

- Referências verificadas: Plugin Contract v1.0, Core API 1.1.0, Resource Registry v1 / Administrative Read Context v1
  e Host Capabilities v1 do Core branch `feature/atlas-admin-plugin-contracts` (`c833ac3`).
- A página do Superadmin usa o template `client_base.html` e o shell Dashboard do host. «Validar contexto» foi
  substituído por «Selecionar cliente»; a lista de bases mostra nome, servidor e estado do Registry. Os textos novos
  acompanham a alternância PT/EN do shell.
- As mensagens descrevem a capacidade disponível sem pedir login artificial como cliente. Operações sem grant
  não são apresentadas como disponíveis.
- A interface de cliente oculta controlos de mutação quando faltam os grants `sql-manager:manage` ou
  `sql-manager:delete`; o backend Core e a validação existente continuam a ser autoridade final.
- `DatabaseRegistry.discover()` também confere localmente o `account_id` de cada resultado para defesa adicional
  contra respostas inesperadas do provider.
- Testes locais usam o Core da branch `feature/atlas-admin-plugin-contracts` e contas A/B sintéticas. A suite SQL,
  Registry e broker passou (72 testes); os 4 testes PHP foram ignorados por ausência de PHP CLI. A suite SSH teve
  4 testes aprovados e 1 erro `ModuleNotFoundError: paramiko`; a dependência opcional não existe na wheelhouse
  aprovada. O resolver oficial aceitou a wheel 0.7.15 e confirmou lifecycle ativo/inativo e falha fechada sem provider.
- Nenhuma instalação ou operação de SQL foi realizada no Atlas DEV. A validação visual real, phpMyAdmin, leitura,
  escrita e revogação continuam por executar após existir autorização administrativa host-owned.

## Validação da versão 0.6.2 (histórico)

- Suite SQL Manager: 43 testes passaram, incluindo rotas, autorização, CSRF, lifecycle, isolamento, seleção de servidor,
  entitlements, MariaDB sintético e transporte SSH.
- Core da branch `feature/atlas-resource-registry-admin-context`: 26 testes de Resource Registry, contexto de conta e
  Service Entitlements passaram.
- A wheel foi instalada no ambiente virtual de teste e aceite pelo resolver oficial (`core_plugin_sources` e
  `resolve_installed_plugin`), com ID, versão, entry point e manifesto verificados.
- Artefacto: `47flare_sql_manager_plugin-0.6.2-py3-none-any.whl`; SHA-256
  `4607601e1d02e16489384e543caf81a8bf50fffef881d9e2dd7529cdf415ae94`.
- A validação Superadmin cobre contas A/B, troca de seleção, entitlement contextual e revogação do contexto.
- Nenhuma instalação ou ativação foi feita no Atlas DEV.

## Correções de interface (0.6.3)

- A criação de utilizadores guarda a referência ao formulário antes do pedido assíncrono; o reset já não depende de `event.currentTarget` depois do `await`.
- A eliminação de bases e utilizadores usa um diálogo nativo HTML `<dialog>` com confirmação pelo nome exato. Cancelar ou falhar a abertura do diálogo não envia pedidos SQL.
- A rota de eliminação de utilizadores valida o identificador e exige `confirm_username` igual ao nome alvo antes de aceder ao provider. CSRF e a permissão `sql-manager:delete` continuam obrigatórios.
- Regressão: 43 testes Python e 4 testes JavaScript passaram. O harness Python foi executado contra o Core administrativo extraído no diretório do teste; executar diretamente da raiz seleciona o Core antigo e falha a inicialização do fixture.
- A limpeza A/B de CT 47003 permanece pendente: a sessão de browser disponível não está autenticada e o acesso SQL de gestão a partir do node1 foi recusado pelo MariaDB por origem não autorizada. Nenhum grant foi ampliado e nenhum recurso foi eliminado.

Artefacto 0.6.3: `47flare_sql_manager_plugin-0.6.3-py3-none-any.whl`; SHA-256
`6f2d7bbbd258b64f8164626e3459f11696e2fa10e47c3bd4ac9eebfc431c0c17`.
O resolver oficial do Plugin Manager aceitou a wheel instalada, verificou a rota sem provider e o lifecycle desativado. Não foi instalada no runtime DEV.

## MC-SQL-ADMIN-02 — Resource Authorization v1 / Gateway 1.2

Referência inspecionada: Core `feature/mc-core-admin-01`, commit `ca3799a43af5f4e271f1db247883bb56eb4668cb`, documento `docs/core/ADMIN_RESOURCE_AUTHORIZATION_V1.md`; Plugin Contract v1.0, Core API 1.1.0, Resource Registry v1. O contrato e o Gateway Authorization 1.2 estavam na branch de desenvolvimento e não foram instalados no DEV durante esta missão.

O percurso Superadmin agora exige conta escolhida explicitamente e POST com CSRF para cada recurso ativo. O SQL Manager revalida a conta por `core.account_context`, consulta apenas o seu próprio recurso `database` por `context.resources`, confirma conta/serviço/proprietário/estado e pede ao Core um grant `core.resource_authorization` de 60 segundos para `view`, `manage` ou `delete`. Revalida a referência imediatamente antes dos efeitos e revoga-a no fim do pedido; referências opacas nunca entram no browser, URL ou logs. Eventos de falha de revogação são sanitizados.

O painel administrativo por base lista apenas utilizadores com privilégios efetivos nessa base; permite gerir/revogar esses privilégios, abrir o Gateway quando o provider declara o target pronto e eliminar a base com confirmação pelo nome. O broker Signon aceita apenas os claims administrativos fixos `actor_role=superadmin`, `authorization_mode=admin_scoped` e `operation`; as credenciais temporárias recebem exclusivamente `SELECT`/`SHOW VIEW` para `view`, ou o conjunto limitado de DDL/DML por base para `sql-write`. O servidor MariaDB continua a impor os grants. Não se criam sessões de cliente.

O escopo do Core é por recurso de base de dados. Por isso a versão não oferece ao Superadmin criação de base sem recurso pré-existente, criação/remoção global de utilizadores SQL, alteração de password, nem grants globais. Essas operações exigem um recurso e operação host-owned apropriados para um principal SQL ou serviço; não são simuladas a partir de um grant de base. Alterações de privilégios estão limitadas à base selecionada e passam pela política efetiva do adaptador SQL.

### Preparação host-owned

Para integrar esta wheel, o catálogo privado e a `PluginDistributionSpec` do host têm de aprovar `core.resource_authorization` apenas para `sql-manager`, além dos port keys já usados (`sql-manager.sql`, `core.service_entitlements`, `core.account_context`, `core.account_directory`, `core.plugin_storage`, `sql-manager.signon`). O host mantém a sua política Core de `admin:resources:authorize`, grants de operação por conta/recurso e permissões do manifesto. O Gateway 1.2 deve mapear `sql-manager.database` para `admin_operation=view` e `sql-manager.database.write` para `admin_operation=sql-write`, com as permissões correspondentes; a UI só mostra o botão quando o provider do host confirma target configurado. Sem a facade, aprovação da distribuição ou política compatível, as ações administrativas/phpMyAdmin falham fechadamente. Não adicionar estas aprovações à configuração privada do host pelo plugin.

O alvo de integração do pacote é versão `0.7.16`. A suite SQL Manager passou: 53 testes, com 1 teste de laboratório MariaDB ignorado porque não foi configurado nesta sessão. Os testes focados do Core para Resource Authorization e Application Gateway passaram: 27. O resolver oficial aceitou a wheel instalada temporariamente, confirmou o lifecycle ativo/inativo e a falha fechada sem provider. Os 4 testes HTTP PHP ficaram ignorados localmente por ausência de PHP CLI. Os testes HTTP PHP isolados 3/3 executados anteriormente em CT 47003 pertencem à validação da sessão Signon e não demonstram teste de escrita/isolamento Gateway da nova integração.

Wheel `47flare_sql_manager_plugin-0.7.16-py3-none-any.whl`; SHA-256 `8de337b15565f317ecc84be36bf44ba90cc056cf88b69bbb8f767c424d44453b`. Os testes HTTP A/B desta versão usam contas, recursos, permissões e bases sintéticas; não houve chamadas ao MariaDB DEV, alterações no Core, instalação no CT 47000 ou execução contra o CT 247. O teste real de Gateway/phpMyAdmin depende da publicação e composição host-owned do contrato 1.2 e deve ocorrer separadamente no CT 47003.

## MC-SQL-ADMIN-AUTH-01 — Diagnóstico sanitizado (0.7.19)

Na versão 0.7.18, a rota administrativa convertia qualquer recusa da porta `core.resource_authorization` em `admin_operation_denied`. Isso escondia a fase e a razão contratual, impossibilitando distinguir uma negação de identidade/política de uma falha de associação, serviço, recurso ou operação. A causa específica do pedido DEV só pode ser confirmada após a distribuição diagnóstica responder ao pedido real.

A 0.7.19 mantém o erro funcional genérico e acrescenta `diagnostic.stage` e `diagnostic.code` apenas à resposta da rota Superadmin. Os códigos passam por allowlist baseada em `ADMIN_RESOURCE_AUTHORIZATION_V1.md`; exceções arbitrárias são normalizadas para `authorization_unavailable`. Fases aceites: `authorize`, `grant_response`, `revalidate` e `operation`. Os mesmos dois enums sanitizados são incluídos no evento de auditoria da recusa. Referências opacas, IDs, dados pessoais, mensagens de exceção, tokens, credenciais e corpos de pedidos não são incluídos pelo diagnóstico.

## MC-SQL-AUDIT-E2E-06 — Eventos tipados do Core (0.7.20)

As operações SQL e Signon emitem eventos através de `context.services.audit` no contrato MC-LOGS-02. O envelope usa apenas `category`, `result`, `severity`, `reason_code` e `metadata` allowlisted. Resultados internos `requested`, `succeeded`, `retry` e `registry_sync_failed` são normalizados para `pending`, `success`, `pending` e `uncertain`. IDs de recursos não são enviados; quando existe recurso associado, a metadata contém apenas `resource_hash` SHA-256 e `resource_type`.

As escritas exigem um evento durável `pending` antes do efeito no SQL. Falha de auditoria bloqueia a escrita e devolve `audit_unavailable`. Depois de uma escrita executada, falha ao gravar o resultado devolve `operation_completed_audit_unavailable`, indicando explicitamente que a operação pode ter sido concluída e não deve ser repetida cegamente. Na emissão de credenciais Signon, a falha do evento de conclusão provoca revogação/limpeza da lease; se a limpeza falhar, a lease permanece no fluxo de recuperação.

O plugin não altera a decisão de `resource_authorization.revalidate`. O motivo `authorization_state_unavailable` e a exceção interna continuam sob diagnóstico do Core; estes eventos do plugin não substituem nem duplicam essa auditoria host-owned.

### Execução da suite de integração Core

`tests/test_sql_manager_plugin.py` exercita o Resource Registry e o Plugin Manager através do pacote `core` presente na checkout importada. A cópia histórica de `core/resource_registry.py` incluída nesta branch antecede o parâmetro opcional `account_context_resolver`; não se deve alterar o contrato para acomodar esse snapshot. Executar a suite com a checkout MC-LOGS-02 compatível antes do diretório do plugin em `sys.path`. O Core prefixa eventos duráveis com o ID do plugin, pelo que as asserções devem aceitar `sql-manager.<event>`.

O resultado permite identificar a próxima verificação sem enfraquecer a autorização: `authorize/admin_authorization_denied` exige rever a decisão Core `admin:resources:authorize`; `authorize/account_context_invalid`, `service_association_unavailable`, `service_unavailable` ou `resource_unavailable` identifica o vínculo correspondente; `authorize/operation_not_approved` aponta para a política de operação; `revalidate/authorization_revalidation_denied` indica que a condição deixou de ser válida após emissão. Não se deve transformar nenhum destes resultados numa concessão global. A emissão permanece limitada às contas e recursos sintéticos A/B explicitamente autorizados.

Testes de regressão incluem recusa estável, revalidação negativa e redaction de mensagens arbitrárias. A suite `test_sql_manager_plugin` requer a checkout Core compatível com Administrative Resource Authorization; carregá-la com o Core legado embutido na worktree falha na preparação do fixture (`account_context_resolver` não suportado), antes de executar testes do plugin. Com a checkout Core compatível selecionada primeiro em `sys.path`, 26/26 testes passaram.

## MC-STORAGE-PROVIDERS-01 — Customer Storage Accounting v1 (0.7.21)

O SQL Manager reporta a leitura de bytes pelo contrato `core.customer_storage`, associando-a ao ID canónico ativo do Resource Registry. Para clientes, reporta após a listagem autorizada da própria conta; para Superadmin, apenas depois da operação `view` aprovada e revalidada no recurso explicitamente selecionado. A atribuição usa `core.service_entitlements` (`storage`, unidade `bytes`) ou `null` quando o limite não está disponível.

A fonte são `DATA_LENGTH + INDEX_LENGTH` de `information_schema.TABLES`. Como MariaDB documenta que InnoDB/XtraDB pode devolver estimativas, o Core recebe `state=estimated`, timestamp UTC, e não inclui estes bytes no agregado de medições exatas. O detalhe por recurso mostra valor/estado; não é ocupação física total do datadir e não impõe quotas. Sem a porta host-owned aprovada, a medição continua desconhecida. Ver [SQL_MANAGER_CUSTOMER_STORAGE_V1.md](SQL_MANAGER_CUSTOMER_STORAGE_V1.md).
