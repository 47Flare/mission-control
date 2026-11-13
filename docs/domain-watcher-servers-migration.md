# Migração do inventário Domain Watcher para Servers Manager

## Estado e decisão de autoridade

A missão DW-03 estabelece o **Servers Manager** como autoridade única sobre servidores, alojamentos e hierarquia de infraestrutura. O Domain Watcher mantém domínios, associação domínio-conta, prova DNS TXT, monitores e notificações. Não existe código do Servers Manager nesta branch e nenhum ficheiro desse plugin foi alterado.

Na branch `feature/domain-watcher`, commit base `7d5ed9028bde6fea99149cdb89bb123916c15563`, havia um inventário de hosting implementado em `domain_watcher/hosting.py`, modelos em `domain_watcher/contracts.py`, rotas `/admin/hosting-servers`, `/hosting-servers`, `/domains/<id>/hosting` e `/admin/domains/<id>/hosting`, e relações administrativas domínio-servidor e conta-servidor. A implementação era feita sobre adapters injetados; não foi encontrado adapter durável nem caminho de SQLite para estes repositórios nesta worktree. Os testes usavam exclusivamente `tests/domain_watcher_fakes.py` em memória. Portanto, **não foi encontrado dado operacional persistido localmente a migrar**. A integração futura deve confirmar no host real que nunca foi injetado outro adapter durável antes de remover uma instalação antiga.

## Modelos antigos e identificadores

### `HostingServer`

| Campo | Finalidade antiga | Migração/conservação |
|---|---|---|
| `id` | UUID hex, identidade interna do servidor | Preservar como referência histórica/import key; Servers deve gerar identidade canónica própria e manter alias se necessário. |
| `key` | Chave única legível para administração | Preservar como chave histórica/alias. |
| `name` | Nome de apresentação | Migrar para nome do recurso Servers. |
| `hosting_type` | `47FLARE_SHARED`, `47FLARE_DEDICATED`, `CUSTOMER_MANAGED_HOST`, `EXTERNAL_HOSTING` | Migrar como classificação, rever mapeamento no schema Servers. |
| `administrative_state` | `ACTIVE`, `SUSPENDED`, `ARCHIVED` | Preservar estado e datas de arquivo onde disponíveis. |
| `created_at`, `updated_at` | Datas de criação/alteração | Preservar; snapshots dos adapters não têm sempre log detalhado de alterações. |
| `physical_owner`, `managed_by` | Proprietário físico e gestor operacional, independentes | Migrar separadamente; não os colapsar numa única noção de owner. |
| `description` | Texto administrativo | Migrar apenas se política Servers permitir. |
| `public_hostname`, `public_connection_endpoint` | Destinos públicos de ligação | Tratar como informação técnica sensível; não exportar para Resource Registry. |
| `infrastructure_ref` | Referência opaca a infraestrutura/VM/container | Migrar como referência; não assumir que corresponde a servidor físico. |
| `service_endpoints` | Endpoints técnicos por serviço | Migrar para a área técnica protegida de Servers, nunca para metadata partilhada sem revisão. |
| `client_visible`, `client_visible_services` | Exposição de servidor/serviços à conta | Migrar como política de visibilidade, sujeita à autorização Servers/Core. |

### `HostingAssignment`

| Campo | Finalidade antiga | Migração/conservação |
|---|---|---|
| `id` | UUID hex da atribuição | Preservar como ID de origem e chave de idempotência de importação. |
| `assignment_type` | `account` ou `domain` | Converter em relação tipada de Servers ou associação domínio-alojamento, conforme a autoridade acordada. |
| `resource_id` | ID de conta Atlas ou ID de domínio local | Não reinterpretar: guardar namespace/origem; domínios continuam propriedade do Domainer. |
| `server_id` | `HostingServer.id` local | Mapear para ID canónico Servers e manter alias durante migração. |
| `assigned_at`, `ended_at` | Intervalo histórico de atribuição | Preservar integralmente; `ended_at=null` representa atribuição ativa. |
| `metadata` | Metadados opcionais da associação | Preservar allowlisted e sem credenciais. |
| `effective_target_type`, `effective_target_ref` | Destino opcional `server`, `vm`, `container` ou `external` | Migrar como destino hierárquico/referência técnica; não afirmar equivalência entre domain e host físico. |

As atribuições antigas permitiam um domínio com uma atribuição ativa; a troca terminava a atribuição anterior e criava outra. Uma conta podia ter várias atribuições a servidores e um servidor podia ser partilhado por contas. A implementação de histórico era append/close no repository, não um event log imutável com todas as alterações de campos.

## Contratos e rotas da implementação anterior

Os adapters `HostingRepository` expunham `get_server`, `find_server`, `list_servers`, `save_server`, `list_assignments`, `save_assignment` e `transaction`. `AccountDirectory` expunha `exists(account_id)`. Eram contratos internos da feature, não contratos de storage do Atlas.

Rotas antigas removidas do domínio ativo:

| Método e rota | Operação anterior | Destino funcional |
|---|---|---|
| `GET /hosting-servers` | Lista servidores associados à conta atual | Servers Manager |
| `GET /domains/<id>/hosting` | Lê o servidor atribuído ao domínio | Domainer consulta a relação de alojamento via Resource Registry quando publicada/permitida |
| `GET /admin/hosting-servers` | Inventário administrativo e contagens | Servers Manager |
| `POST /admin/hosting-servers` | Criação | Servers Manager |
| `PATCH /admin/hosting-servers/<id>` | Alteração | Servers Manager |
| `POST /admin/hosting-servers/<id>/archive` | Arquivo e fecho de atribuições | Servers Manager |
| `POST /admin/hosting-servers/<id>/accounts` | Associação servidor-conta | Servers Manager |
| `DELETE /admin/hosting-servers/<id>/accounts/<account>` | Termina associação servidor-conta | Servers Manager |
| `GET /admin/hosting-servers/<id>/associations` | Lista contas/domínios do servidor | Servers Manager |
| `POST /admin/domains/<id>/hosting` | Atribui/termina domínio-servidor | Associação autorizada Domainer→hosting passa a usar referência estável do Registry, depois de estabelecido contrato de escrita/autoridade |

O `hosting_type` que existia no modelo `Domain` e na API de atualização de metadados também foi removido: classificação de alojamento pertence a Servers. Se for necessário classificar o DNS/provider do domínio, deve ser criado um campo de domínio com semântica própria, sem reutilizar esse nome.

## Resource Registry v1 e relações

Antes da separação, o manifesto do Domain Watcher declarava:

- tipo `domain`, metadata allowlisted `fqdn:string`;
- tipo `domain-watcher.hosting`, metadata `name`, `hosting_type`, `managed_by`;
- relação `domain-watcher.domain.hosted_on`, domínio → `domain-watcher.hosting`.

A declaração não publica nem concede leitura por si só. As chamadas públicas disponíveis em `context.resources` incluem `register`, `update`, `invalidate`, `relate`, `unrelate`, `discover`, `get`, `related` e `discover_services`. Leitura exige scopes permitidos pelo host em `PluginSource.resource_read_types/resource_read_relations` e autorização Core. `register` exige associação ativa à conta para serviço do próprio fornecedor.

Com DW-03, Domain Watcher mantém apenas o tipo `domain`; as declarações `domain-watcher.hosting` e `domain-watcher.domain.hosted_on` são retiradas do manifesto. O Domainer não regista nem atualiza recursos de Servers. Servers Manager declara e publica os seus tipos de alojamento/servidor e relação hierárquica (por exemplo, hosting → server/VM) conforme a sua implementação aprovada.

**Limitação contratual:** Resource Registry v1 não tem operação genérica de “associar domínio existente a recurso de outro provider”: `relate` só permite ao fornecedor do recurso de origem criar uma relação declarada no manifesto; a documentação de integração ainda apresenta `domainer.domain.hosted_on` para esta finalidade, mas o tipo de alojamento pertencerá ao provider Servers. Para manter autoridade única no Servers e permitir associação administrativa pelo Domainer, os agentes/Core têm de definir qual provider declara a relação e quem está autorizado a criá-la. Não se improvisa endpoint privado nem se declara a relação antiga sob novo nome sem essa decisão. Até existir contrato, o Domainer conserva o ID estável de alojamento como referência não autoritativa de monitorização apenas se autorizado pelo host; não mostra detalhes de infraestrutura nem alega uma relação Registry criada.

O consumidor poderá usar `discover("hosting", permission=...)`, `get(id, permission=...)` e `related(...)` apenas se Servers declarar os tipos/relações e o host conceder scope. `get` confirma que o recurso continua ativo e acessível. Não há descoberta por domínio/FQDN, busca textual ou resolução de ID externo no contrato v1.

## Dependências internas que deixam de existir

- Domain Watcher deixa de instanciar `HostingRegistry` e deixa de requerer `hosting_repository` ou `account_directory` para arrancar e monitorizar domínios.
- O dashboard de domínios deixa de contar/mostrar inventário ou associações de servidores.
- O publisher deixa de declarar ou registar recursos de hosting e relações de infraestrutura.
- Permissões `domain-watcher:hosting-view` e `domain-watcher:hosting-admin` deixam de ser declaradas.
- Rotas e testes exclusivos de CRUD, arquivo e associação de servidores são removidos do plugin ativo; o contrato e os testes da versão anterior são preservados conceptualmente neste documento para importação por Servers.
- A disponibilidade do Servers Manager não bloqueia gestão, prova DNS nem monitorização HTTP/HTTPS de domínios.

## Estratégia de transferência e compatibilidade

1. Confirmar fonte de dados do adapter antigo e existência de dados antes de qualquer importação. Nesta worktree não foi encontrado adapter persistente nem ficheiro DB Domain/Hosting; portanto não há lote a exportar conhecido.
2. Se uma instalação antiga tiver persistido os modelos, exportar snapshots `HostingServer` e **todas** `HostingAssignment`, incluindo terminadas. Nunca apagar ou sobrescrever a origem durante migração.
3. Importar Servers por lote idempotente usando origem+ID antigo como chave externa; guardar mapeamento antigo→novo para servidor, conta, domínio e atribuição.
4. Converter intervalos em relações históricas mantendo IDs de origem, timestamps e metadados. Resolver domínio apenas pelo ID/namespace do Domainer; não transferir autoridade do domínio.
5. Reconciliar quantidades, atribuições ativas e terminadas, estados, visibilidade e endpoints técnicos por contagem/hash e amostra auditável. Não expor valores de endpoints em logs de migração.
6. Só depois de verificada a importação, ativar APIs/UI Servers. Não manter duas implementações ativas; uma janela de leitura/exportação antiga pode existir temporariamente, sem escrita, mediante plano explícito de compatibilidade.
7. Referências antigas de `server_id`/`HostingAssignment.id` só são aceites no import/alias de migração. O novo Domainer não as resolve localmente; converte-as para IDs Registry através do mapa de migração ou recusa-as com resposta explícita até atualização da associação.

Nenhum dado é eliminado nesta missão. A remoção de código de um adapter futuro não pode implicar remoção da store antiga. Não há migração em runtime nem cópia automática de dados.

## Estado de remoção nesta revisão

Com esta revisão ficam removidos do código ativo Domain Watcher: `HostingRegistry`, `HostingServer`, `HostingAssignment`, `HostingRepository`, `HostingServerView`, `DomainRegistryView`, endpoints de inventário/alojamento e permissões hosting. O manifesto deixa de publicar o tipo/relação antigos. Não há compatibilidade operacional temporária no plugin; este documento é a preservação do contrato de transferência. O Domainer ainda aguarda no Registry v1 um modelo de relação/autoridade compatível com a política do host para associar domínio a alojamento provido pelo Servers.

## Critérios de conclusão da migração

- Servers Manager é a única autoridade de escrita e leitura administrativa sobre servidores, alojamentos, diretórios, bases de dados e hierarquia.
- Todos os IDs e toda a história de associação anterior ficam mapeados ou são explicitamente declarados inexistentes após verificação de fonte.
- Servers publica tipos/relações Registry versionados sem segredos e com scopes de leitura aprovados.
- Domainer publica só `domain`, consulta referências autorizadas sem aceder a store/API privada Servers, e permanece funcional se Servers estiver ausente.
- Não existem rotas, permissões, modelos, repositórios ou workers de servidores no Domain Watcher.
- Testes de composição provam arranque e gestão DNS/monitorização com `context.resources=None`/Servers ausente, e consulta isolada quando a vista Registry está disponível.
