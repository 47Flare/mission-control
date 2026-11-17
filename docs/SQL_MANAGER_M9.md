# SQL Manager — Missão 9

## Versão e distribuição

A distribuição passou a `0.6.0`. O ID do plugin e o nome do entry point Python são ambos `sql-manager`, conforme a regra exata do Plugin Manager. O manifesto e o metadata da wheel têm de manter o mesmo ID, factory, versão e permissões. A validação final instala a wheel numa pasta isolada e chama `core.plugin_sources.core_plugin_sources(..., allow_source_tree=False, additional_plugin_specs=...)`, seguindo a composição oficial do Core. Não basta importar a factory.

## Serviço e Resource Registry

O plugin já não recebe nem persiste `service_id` na configuração MariaDB. Em cada operação de Registry, resolve `sql-manager.sql` pelo `context.resources.resolve_service_id(..., permission=...)`, usa o `ClientContext` atual e volta a resolver os recursos com `get`/`discover`. A reconciliação exige scope host-owned `resource_read_types=("database",)` porque chama `discover("database")`. Não existem relações inventadas.

O provider `sql-manager.sql` continua a ser host-owned e obrigatório para operações SQL. `server_id`, endpoints e ligações continuam a vir do host; o resource Registry do Servers Manager não transporta endpoint ou credenciais. A descoberta opcional futura pode ler `database_service` e `server` e a relação `servers-manager.server.hosts_database_service` apenas se o host aprovar esses scopes. A resolução de endpoint/credenciais permanece responsabilidade de configuração confiável do host. Não se consulta a base interna do Servers Manager.

## Service Entitlements e quotas

As chaves de limite do produto são `databases` e `sql_users`, ambas com unidade `count`, sob o service key `sql-manager.sql`. O plugin consulta `core.service_entitlements.limits_for_service("sql-manager.sql", permission=...)` usando a permissão da operação corrente e aplica o limite efetivo antes de cada criação. Limites locais confiáveis da porta podem apenas reduzir o limite do pacote. Unidade, tipo ou valor inválidos, ausência do provider ou ausência de limite causam recusa `503` (`database_quota_unavailable` ou `sql_user_quota_unavailable`); ausência não significa ilimitado. O adaptador usa lock MariaDB nomeado para serializar contagem e criação concorrentes no mesmo namespace.

Não há persistência não secreta do plugin que justifique Plugin Storage. Configuração de servidores e segredos continuam host-owned. Não guardar passwords SQL/chaves SSH em Plugin Storage.

## Configuração exata no catálogo privado

O host deve aprovar uma entrada `PluginDistributionSpec` com:

```python
PluginDistributionSpec(
    name="sql-manager",
    distribution_name="47flare-sql-manager-plugin",
    entry_point_name="sql-manager",
    entry_point_value="flare_sql_manager:create_plugin",
    module_name="flare_sql_manager",
    manifest_path="flare_sql_manager/manifest.json",
    port_keys=("sql-manager.sql", "core.service_entitlements"),
    initialize_on_startup=True,
    resource_read_types=("database",),
    resource_read_relations=(),
)
```

O provider SQL tem de resolver servidores permitidos para a conta ativa, autenticar-se por TLS validado ou pelo perfil SSH já aprovado, aplicar limites de operação, e devolver erros sanitizados. A associação ativa `sql-manager.sql` tem de existir no catálogo de serviços do Core. As permissões do manifesto são `sql-manager:view`, `sql-manager:manage`, `sql-manager:delete` e `sql-manager:admin`; o host aplica grants individuais e deny continua a prevalecer. As quotas são lidas através de `core.service_entitlements`; não são configuradas como limites independentes duplicados no manifesto.

## Alinhamento futuro com Application Gateway

Não se implementa phpMyAdmin nesta missão. Para a autorização Gateway experimental v1.0.0, a integração futura deve alinhar: service key `sql-manager.sql`; permissões realmente declaradas/concedidas pelo SQL Manager; recurso `database` emitido por `context.resources`; propriedade/conta/serviço ativos; e revalidação da autorização pelo Gateway durante a sessão. O exemplo antigo `sql-manager:database_access` não está declarado no manifesto atual e não pode ser tratado como aprovado. A sessão Gateway nunca deve receber credencial administrativa SQL.

## Estado de instalação DEV

Esta missão não instala nem ativa no CT 47000. A instalação depende da aprovação host-owned da entrada acima, do provider SQL, da associação de serviço e dos grants por conta. A wheel compatível com o resolver é necessária, mas não substitui essas aprovações.

Wheel reconstruída: `47flare_sql_manager_plugin-0.6.0-py3-none-any.whl`, SHA-256 `27ed52eb6e8b4975217948ef3da3135ed39b1bac67389db2f2b224e6b5dc911c`.

## Correção de contexto Superadmin (0.6.1 — estado histórico)

O comportamento desta secção foi atualizado na 0.6.2 para usar Resource Registry Administrative Read Context v1.
Ver [SQL_MANAGER_SUPERADMIN_CONTEXT.md](SQL_MANAGER_SUPERADMIN_CONTEXT.md) para o fluxo e os testes atuais.

Na versão 0.6.1, o caminho do cliente continuava vinculado ao contexto selecionado pelo Core. Superadmins recebiam um seletor explícito baseado em `core.account_directory` e `core.account_context`; a seleção não se tornava uma sessão cliente. As rotas de dados recusavam essa sessão com HTTP 409 porque o Resource Registry ainda limitava as leituras ao contexto cliente. Esse bloqueio de leitura foi substituído na 0.6.2; as mutações SQL continuam recusadas no contexto Superadmin.

A wheel 0.6.1 foi produzida com `setuptools==84.2.1` e `wheel==0.48.0`: `47flare_sql_manager_plugin-0.6.1-py3-none-any.whl`, SHA-256 `e37438ca251ba7655af9fe54a14477fa164eaf86f3ed266998bc36369cdda561`. O resolver oficial aceitou a distribuição instalada, verificou a rota fail-closed sem provider e o lifecycle desativado.

## Testes

Na alteração 0.6.1 passaram 42 testes SQL Manager (incluindo autorização/CSRF/isolamento, adaptador, políticas, SSH e utilizadores); a suite de laboratório MariaDB foi ignorada porque não havia laboratório descartável explicitamente configurado. O smoke da wheel pelo resolver oficial passou. Não houve ligação a MariaDB nem operação SQL nesta correção.

O smoke `tests/plugin_manager_distribution_smoke.py <wheel-target>` validou a wheel efetivamente instalada com o resolver oficial, ativou-a e verificou rota/health, execução fail-closed sem provider e lifecycle desativado. Passaram 38 testes SQL Manager (um teste MariaDB real ignorado por ausência de credenciais configuradas) e 57 testes Core/Registry/Entitlements/Plugin Distribution/Lifecycle. O harness real de laboratório da Missão 7 permanece preservado; não foi repetido nesta missão e não foi contactado CT 247 nem CT 47000.
