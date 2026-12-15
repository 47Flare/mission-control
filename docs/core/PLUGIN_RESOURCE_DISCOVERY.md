# Resource Registry e descoberta entre plugins

**Contrato:** Resource Registry v1, extensão declarativa opcional ao Plugin Contract v1.0 / Core API 1.1.0.
**Código:** `core/resource_registry.py`, `core/contracts.py`, `core/plugin_registry.py`, `core/plugins.py`.
**Estado:** Resource Registry v1 e as leituras com contexto administrativo estão publicados no standalone DEV. O catálogo host-owned limita os tipos e relações por consumidor; declarações de manifesto não concedem scopes.

### Projeção comum de domínios por conta

O Core apresenta serviços de domínio a partir das associações ativas do Resource Registry e do serviço ativo da própria conta. Não usa a tabela histórica de ligações domínio↔plugin como segunda fonte de serviços visíveis. Um recurso pode declarar opcionalmente `domain_key`, que identifica qual campo `string` dos metadados declarados contém o domínio canónico (por exemplo, `domain`). A declaração é descritiva: não cria associação, não valida propriedade, não concede grants e não autoriza operações do plugin.

```json
{"id":"maily.domain","version":"1.0.0",
 "metadata":{"domain":"string"},"domain_key":"domain"}
```

Tipos antigos permanecem válidos. O tipo comum `domain` mantém a convenção histórica `fqdn` quando `domain_key` não está declarado. A projeção de cliente é host-only, valida a sessão/conta, associação ativa, fornecedor/época e serviço em cada leitura, devolve apenas domínio/tipo/fornecedor/serviço necessários à interface e nunca devolve referências externas nem metadados completos. A lógica de negócio e as operações continuam pertencendo ao plugin fornecedor.

## Modelo existente e decisão

O Core já mantém contas, memberships, grants, `core_servers`, catálogo de serviços e associações conta-serviço em `standalone.sqlite3`. Não existe um modelo comum de recursos nem relações entre esses modelos. O Registry adiciona um **índice privado de referências** em `instance/resource-registry.sqlite3`; não replica bases de dados de plugins e não altera o schema administrativo v6.

O modelo existente continua a ser fonte de verdade para contas, catálogo/associação de serviços e servidores Core. A tabela `core_servers` é projetada para o Registry como recurso `server`, contendo apenas ID e nome. Endpoint e notas não são copiados nem expostos. Recursos técnicos adicionais são registados pelo plugin responsável. O Registry mantém tipo, conta, fornecedor, serviço, estado, referência opaca, metadados declarados, revisão e última validação.

O SQLite dedicado é privado ao utilizador de serviço e começa na versão 1. Não há API HTTP global nem ligação SQLite fornecida aos plugins.

## Manifesto v1

O campo é opcional. Manifestos antigos permanecem válidos. Um plugin que fornece recursos declara a extensão versionada:

```json
{
  "name": "domainer",
  "version": "1.0.0",
  "entrypoint": "domainer_plugin:create_plugin",
  "api_min": "1.1.0",
  "api_max": "1.1.0",
  "dependencies": [],
  "permissions": ["domainer:read", "domainer:manage"],
  "resource_registry": {
    "version": 1,
    "types": [
      {"id": "domain", "version": "1.0.0", "metadata": {"fqdn": "string"}}
    ],
    "relations": [
      {"id": "domainer.domain.hosted_on", "source_type": "domain", "target_type": "hosting"}
    ]
  }
}
```

Tipos comuns como `domain`, `server`, `hosting`, `database` e `mail_service` são IDs globais extensíveis. Tipos próprios podem usar um ID namespaced. Relações têm ID namespaced pelo plugin (`<plugin-id>.<relation>`), declaram tipo de origem e destino e só podem ser criadas pelo fornecedor do recurso de origem.

O `metadata` é allowlisted por campo e aceita apenas `string`, `integer` e `boolean`. Strings têm limite, o JSON total é limitado a 8 KiB e chaves com nomes de password, segredo, token, credencial ou chave são rejeitadas. **Não guardar passwords, tokens, endpoints com credenciais ou dados técnicos arbitrários em metadados.** Segredos permanecem no Secret Store/configuração privada; o Registry guarda apenas referências opacas.

Declarar um tipo ou relação não concede autorização de leitura. Também não ativa um plugin nem cria serviços.

## Acesso de plugins

O host injeta a vista `context.resources` apenas na composição de uma fonte aprovada. O `PluginSource`/catálogo privado do host limita consumidores através de `resource_read_types` e `resource_read_relations`; esses campos são política do host, não autoaprovação do manifesto. Sem scope explícito, não há descoberta de recursos de terceiros.

```python
# A conta e o utilizador para leitura vêm da sessão/contexto Core;
# o plugin não envia account_id para uma consulta de descoberta.
domains = context.resources.discover("domain", permission="maily:read")
domain = context.resources.get(domains[0].id, permission="maily:read")
services = context.resources.discover_services("domain", permission="maily:read")
```

Para uma operação Superadmin, o plugin pede primeiro um contexto por chamada ao port host-approved `core.account_context` e passa esse objeto às leituras. A extensão aditiva de leituras administrativas está definida em [`PLUGIN_RESOURCE_ADMIN_CONTEXT_V1.md`](PLUGIN_RESOURCE_ADMIN_CONTEXT_V1.md). Os métodos não aceitam `account_id` como prova de autorização.

```python
account = context.services.plugin_ports["core.account_context"](selected_account_id)
if account is None:
    raise PermissionError("account_context_unavailable")
databases = context.resources.discover(
    "database", permission="sql-manager:view", context=account)
database = context.resources.get(
    database_id, permission="sql-manager:view", context=account)
```

Métodos do contrato `ResourceRegistryView` (`core.contracts`):

- `register(account_id, service_id, resource_type, external_ref, metadata)` — só tipos declarados pelo plugin. A associação Core tem de estar ativa, pertencer à conta e apontar para catálogo ativo do mesmo plugin. A chamada é idempotente por conta/fornecedor/tipo/época/referência. Devolve ID estável durante essa época.
- `register_admin(account_id, service_id, resource_type, external_ref, metadata, *, permission, context)` — escrita administrativa explícita para um plugin aprovado. Exige identidade Superadmin atual, `ClientContext` obtido novamente de `core.account_context` para a mesma conta, permissão funcional declarada pelo plugin e autorizada pelo Core, tipo declarado, plugin ativo e associação de serviço ativa do próprio plugin. Revalida estes controlos antes e durante a transação e audita `resource.admin_registered`/`resource.admin_validated`. Não altera `register` nem aceita contexto de cliente.
- `update(resource_id, expected_revision=..., metadata=..., status=..., service_id=...)` — apenas recurso próprio e com revisão esperada. Estado pode ser `active`, `stale` ou `revoked`.
- `invalidate(resource_id, expected_revision=...)` — revoga a referência e mantém histórico.
- `invalidate_admin(resource_id, *, expected_revision, permission, context)` — revogação administrativa explícita, reautoriza o Superadmin e o contexto exato da conta e emite `resource.admin_invalidated`. Não permite reativar ou editar recursos.
- `relate(source_id, relation_type, target_id)` / `unrelate(relation_id)` — só relação declarada pelo fornecedor da origem; alvo tem de existir, estar ativo, pertencer à mesma conta e ser servido por fornecedor/serviço ativo.
- `discover(resource_type, permission=..., context=None)` — scope de tipo do host, conta da sessão cliente ou contexto Superadmin validado; apenas recursos ativos e autorização Core reavaliada por recurso.
- `get(resource_id, permission=..., context=None)` — revalida conta, estado, fornecedor, serviço e autorização imediatamente antes de devolver o recurso. Recursos fora da conta devolvem `None`.
- `related(resource_id, relation_type, permission=..., context=None)` — scope de relação do host, e autorização verificada para origem e cada destino. Uma origem fora da conta devolve resultado vazio.
- `discover_services(resource_type, permission=..., context=None)` — serviços ativos associados aos recursos autorizados desse tipo; não lista todo o catálogo da conta.
- `own_services(permission=..., context=...)` — associação de serviço ativa do próprio plugin para a conta selecionada. Clientes têm de fornecer uma permission declarada; Superadmins têm de passar um contexto devolvido pela capacidade host `core.account_context`. Só devolve ID/nome/tipo/estado/provider do próprio plugin. Ver [`PLUGIN_HOST_CAPABILITIES_V1.md`](PLUGIN_HOST_CAPABILITIES_V1.md).

As consultas não aceitam uma conta indicada pelo browser/plugin. Em `register`, o `account_id` é validado pela associação ativa ao serviço do fornecedor e pela sessão cliente atual. As variantes administrativas são separadas e só aceitam um contexto Superadmin que o Core voltou a resolver, uma permissão funcional declarada e uma decisão autorizada para essa conta. A autorização de leitura usa a identidade, contexto da conta e `AuthorizationService` Core, incluindo pacote, grants, estado e `deny`. Cada plugin deve continuar a validar propriedade, limites e estado do seu próprio recurso antes de efeitos externos.

## Relações, autoridade e concorrência

1. O fornecedor regista um recurso apenas na conta onde possui associação de serviço Core ativa.
2. A relação precisa estar no manifesto, começa num recurso do próprio fornecedor e aponta para um recurso existente da mesma conta.
3. O Core confirma que ambos os serviços/provedores estão ativos. Uma relação arbitrária, para outro tenant, tipo não declarado ou alvo inexistente é recusada.
4. Registo e relações são transacionais e auditados. Repetições não duplicam recursos/relações. Atualizações usam `expected_revision`; conflitos concorrentes falham com `ResourceRegistryConflict`.
5. Registos, validações e revogações administrativas produzem eventos distintos na auditoria do Registry. Recursos `stale`, `revoked` ou `unavailable` deixam de aparecer em descoberta operacional. O fornecedor pode revalidar um `stale`; `revoked` cria uma nova identidade de recurso, evitando reutilizar grants ligados à identidade anterior.

Não há listagem global para plugins. O Superadmin dispõe da vista administrativa Core por conta em `GET /dashboard/admin/core/accounts/<account_id>/infrastructure`, documentada em `CORE_CUSTOMER_INFRASTRUCTURE_VIEW.md`. Essa página lê apenas o Registry v1 para a conta já validada, omite referências externas e metadata bruta e não altera relações. Além dessa página Core, a extensão [`PLUGIN_RESOURCE_ADMIN_CONTEXT_V1.md`](PLUGIN_RESOURCE_ADMIN_CONTEXT_V1.md) permite a um plugin autorizado fazer leituras delimitadas por conta através do SDK. Não dá acesso global nem autoriza operações de escrita.

## Lifecycle

No arranque de uma composição, o Core reconcilia o Registry com fontes realmente ativas. Desativar/remover um fornecedor marca recursos e relações como `unavailable`, conserva o histórico e impede descoberta/execução. A reativação incrementa a época do fornecedor: referências antigas não voltam a aparecer. O plugin tem de voltar a validar e registar recursos e relações. Novos recursos recebem IDs diferentes, portanto grants antigos por ID não são restaurados.

Isto acompanha o lifecycle do Plugin Manager; não existe hot-unload seguro. A composição nova é publicada antes de receber tráfego.

## Integração entre plugins

### Domainer

Declara `domain`, regista-o na associação de serviço Domainer e cria `domainer.domain.hosted_on` quando identifica um alojamento de destino autorizado. Para apontar a um servidor, primeiro deve existir a relação de recurso que realmente representa esse destino; não inventa endpoints.

### Filer

Declara `hosting` e `filer.hosting.runs_on`, regista alojamentos na sua associação de serviço e liga-os a um `server` Core ou de fornecedor ativo. Para uma operação de ficheiros, volta a chamar `get(..., permission="filer:read")` e valida caminho/ownership no Filer. O índice Core não autoriza acesso ao agente de ficheiros.

### SQL-eler

Declara `database`, regista a referência à base associada ao serviço SQL-eler e só descobre recursos sob scope aprovado. A existência de acesso a um servidor não concede acesso a bases de dados. Consulta, TLS e privilégios continuam a ser validados pelo SQL-eler.

### Maily

O catálogo estático host-owned limita o Maily aos tipos `maily.domain` e `maily.mailbox`; o plugin só recebe os recursos ativos, associados à conta/serviço selecionados e permitidos pelo contexto e autorização Core. O manifesto não pode ampliar esse scope. `maily.domain` declara `domain_key: "domain"`, permitindo ao Core apresentar domínios ligados a serviços sem criar uma segunda relação Maily domínio↔conta. O plugin continua a descobrir recursos pela conta atual e permissões aprovadas. Credenciais Stalwart e operações de caixas permanecem no plugin/Secret Store.

### Ações futuras da Kiki

O broker pode usar `discover`/`get` para apresentar recursos elegíveis, mas a lista é apenas descoberta. Imediatamente antes da execução deve revalidar a sessão, conta, ação, permissão e recurso; o plugin executor volta a validar ownership e limites. O contrato de ações da Kiki continua experimental e não é ativado por este Registry.

## Testes e limites

`tests/test_core_resource_registry.py` usa duas contas, servidores Core sintéticos, alojamentos, domínios e bases de dados; verifica registo, idempotência, relações, autorização, isolamento, recurso inexistente/revogado/stale, serviço errado, plugin desativado/reinstalado e concorrência. Não usa serviços externos.

O contrato atual é Python in-process no mesmo processo confiável do Core, não API REST ou isolamento de processos. O Core continua sem sandbox de plugins. Nenhum plugin especializado foi instalado ou alterado nesta missão; a validação de integração é sintética até os agentes usarem a extensão. As ações para a futura Kiki permanecem experimentais conforme `PLUGIN_ASSISTANT_ACTIONS_EXPERIMENTAL.md`.
