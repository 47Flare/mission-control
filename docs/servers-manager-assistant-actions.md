# Servers Manager — contrato candidato de ações operacionais

## Estado e base

Este documento prepara a integração do plugin com `assistant_actions`, protocolo-neutral e mediada pelo Core. Branch de trabalho do plugin: `feature/servers-manager-assistant-actions` (base `05777f5`, com alterações locais descritas abaixo). Contratos revistos: Plugin Contract v1.0, Core API 1.1.0 e `PLUGIN_ASSISTANT_ACTIONS_EXPERIMENTAL.md`. A validação vertical desta tranche usou a worktree Core `feature/mcp-plugin-action-context` em `4cad3d3`; é código candidato em evolução, não uma release publicada.

O broker/dispatch continuam candidatos, sem aprovação Atlas nem publicação DEV. O Servers Manager continua exclusivo do Superadmin. O manifesto real do plugin não declara ações assistant. Os testes constroem um manifesto temporário e um `PluginSource` com ações aprovadas pelo host de teste, para validar lifecycle/dispatch sem ativar ações no package.

## Lógica existente a reutilizar

`ServersManagerPlugin.register()` compõe `InventoryStore` com `context.resources`, `core.account_directory`, `core.account_context`, `core.customer_storage` (quando instalado) e `context.services.audit`. As rotas adaptam pedidos, confirmam a identidade Superadmin, validam contas através de `AccountDirectory`/`AccountContext`, chamam os métodos do store, entregam auditoria e sincronizam/repetem a outbox do Registry.

O store é a autoridade local do inventário e já implementa:

| Recurso | Operações locais | Integração existente |
|---|---|---|
| Servidor | criar, editar, arquivar, listar, obter | `sync_server`, refs/outbox e auditoria |
| VM/container | criar, editar, arquivar, listar, obter, hierarquia | `sync_instance`, refs/outbox e relações |
| Alojamento/site | criar, editar, arquivar, listar, obter | `sync_logical`, refs/outbox e relações |
| Diretório | criar, editar, arquivar, listar, obter | `sync_directory`, refs/outbox e relações |
| Serviço BD/base individual | criar, editar, arquivar, listar, obter | `sync_database_resource`, refs/outbox e relações |

As operações `hosting.measure` e `registry.reconcile` têm semântica e risco próprios. Não são incluídas no conjunto inicial de ferramentas MCP. O plugin não tem operações de SSH, SQL, Filer, SFTP, provisionamento ou execução remota.

## Catálogo de operações

IDs são candidatos locais; o Core qualifica-os com `servers-manager.` e o host aprova cada ID. Reads não necessitam de confirmação. Toda a escrita exige confirmação explícita do Core. Arquivar é soft archive de metadados e revoga a publicação Registry; não apaga serviços reais.

Quatro ações de leitura têm declarações e handlers candidatos locais. Não estão declaradas no manifesto real nem registadas pelo lifecycle do plugin:

| ID local | Operação OAuth | Contexto | Parâmetros/resposta |
|---|---|---|---|
| `inventory.summary` | `read` / `mcp:read` | conta selecionada pelo Core | flag de arquivo; contagens por tipo/estado |
| `inventory.search` | `read` / `mcp:read` | conta selecionada pelo Core | pesquisa/filtros; até 100 projeções mínimas |
| `resource.get` | `read` / `mcp:read` | conta selecionada pelo Core | tipo + `local_id`; detalhe sanitizado |
| `resource.relationships` | `read` / `mcp:read` | conta selecionada pelo Core | tipo + `local_id`; relações navegáveis locais |

Os handlers recebem o `ClientContext` resolvido pelo Core fora dos parâmetros e filtram novamente pela associação explícita a `access_account_id`. As projeções distinguem `local_id` de `registry_resource_id`, omitem paths, hostname/IP administrativos e fingerprint SSH; `local_outbox_state` não afirma disponibilidade efetiva no Registry. O lifecycle só foi exercitado num `PluginManager` descartável com manifesto candidato e allowlist host-owned de teste; o manifesto real continua sem declarações e sem registo.

`assistant_action_mutations.py` conserva handlers candidatos para oito tipos de recursos, mas, quando a aplicação partilhada está composta, `build_mutation_action_handlers()` expõe somente `server.create`. As outras mutações ainda chamam o store diretamente e não têm paridade com as rotas; por isso não estão disponíveis através da aplicação composta nem podem ser consideradas prontas para ativação.

| Grupo | Ações | Risco/efeito | Resolução de alvo |
|---|---|---|---|
| Descoberta | `inventory.summary`, `inventory.search`, `resource.get`, `resource.relationships` | baixo/read | contexto de conta autorizado e referências locais explicitamente rotuladas |
| Inventário | `server.create` é o único write handler composto; os restantes `*.create/update/archive/associate_account` são código candidato não registado | write/admin; confirmação Core obrigatória | conta selecionada pelo Core; sem conta-alvo livre nos parâmetros |

`archive` é soft archive e enfileira revogação; não executa operações remotas. A associação altera apenas a conta escolhida pelo Core e preserva as associações existentes. O store valida novamente hosts, relações, contas e dependências. O handler de diretório aceita path como input administrativo, mas nunca o devolve; endpoints de serviço BD, IPs, SSH e fingerprints não são editáveis por estas ações candidatas.

## Autoridade, contexto e permissões

- A identidade do ator, papel Superadmin, grants/denies, estado do pacote/plugin, serviço e permissão são derivados e revalidados pelo Core; não são parâmetros de ação.
- O plugin declara capacidades próprias específicas, candidatas: `servers-manager:inventory.read`, `servers-manager:inventory.write`, `servers-manager:inventory.archive`, `servers-manager:inventory.associate`. Os IDs finais dependem de aprovação Core/catálogo.
- A chave declarativa existente `servers-manager.inventory` continua sendo serviço oferecido; não concede permissões nem entitlement por si só.
- Uma conta-alvo é contexto/objeto autorizado pelo Core, nunca uma asserção de autoridade do modelo. O handler valida cada ID pelo `core.account_directory` e resolve o contexto oficial pelo `core.account_context` imediatamente antes da operação.
- Referências Registry e IDs locais são distintos. Entrada e saída devem indicar explicitamente `registry_resource_id` e `local_id`; nunca converter um no outro por formato ou inferência.
- O browser/dashboard e o MCP devem chamar a mesma camada de operações do plugin, que por sua vez usa `InventoryStore` e os mesmos ports de sincronização/auditoria. Não duplicar SQL nem lógica de associação nos handlers MCP.

## Idempotência, confirmação e auditoria necessárias

O schema SQLite do plugin tem a tabela aditiva `assistant_action_receipts`. `InventoryStore.execute_idempotent_action()` grava o recibo com a mutação local e as linhas de outbox escritas nessa transação. A chamada à Registry e ao sink de auditoria ocorre depois do commit, via `InventoryApplication`; falhas permanecem pendentes/recuperáveis e são reportadas sem declarar `synced`. A chave persistida é um digest composto por ator/conta/ação/idempotency key; o payload tem hash e o resultado fica limitado a 32 KiB. Replay não repete a mutação, e a aplicação pode tentar novamente os efeitos pendentes.

O ledger Core continua responsável por confirmação one-shot e estados de execução. O recibo do plugin fecha a atomicidade de negócio local; não substitui nem concede autorização Core:

1. Core emite confirmação one-shot curta, ligada ao ator autenticado, ação/versão, conta-alvo, refs, parâmetros canónicos e chave de idempotência; a UI apresenta o efeito exato. Um parâmetro booleano `confirm` não conta.
2. No handler, revalidar principal, autorização, entitlement, composição, conta, associações e relações; consumir a confirmação atomicamente.
3. Na mesma transação SQLite que aplica a operação local, o plugin grava o recibo e as linhas de outbox locais produzidas pelo store. Depois do commit, o application service tenta entregar auditoria e sincronizar Registry. Mesma chave+payload devolve resultado anterior; mesma chave com payload diferente dá conflito. Falha de entrega não desfaz uma mutação já confirmada: mantém o estado pendente/recuperável, que não equivale a Registry sincronizado.
4. Persistir auditoria Core de início/resultado e usar o audit outbox do plugin existente. Registar IDs pseudonimizados, ação, estado e correlation ID; omitir parâmetros livres, paths, prompts, secrets e payloads completos.

O Core ainda precisa ligar a aprovação humana ao dispatch final, revalidar identidade/conta/permissão/recurso e manter idempotency key estável nos retries.

## Limitações e gates atuais

O broker Core em edição na worktree `mcp-plugin-action-context` aceita `operation`, OAuth scope, serviço, `result_schema` e referências tipadas; o teste de contrato parseia as 32 declarações candidatas. Isso ainda não é contrato publicado/revisto para DEV.

O Core candidate foi exercitado localmente com handlers sintéticos e stores descartáveis: manifesto/allowlist de teste → registo pelo `PluginManager` → catálogo OAuth REST → projeção `tools/list` do SDK MCP → `tools/call` → rota Core. A execução atual do módulo candidato passa 4/4 testes; inclui fluxo A/B de leitura e a jornada write `server.create` com confirmação Core, aprovação autenticada+CSRF, recibo, efeitos de auditoria/Registry, replay e revogação/expiração. Isto valida uma integração contratual candidata, não uma release aprovada nem deployment DEV. A leitura A/B demonstra filtragem pela conta ativa na fixture, mas ainda não usa a mesma façade/aplicação das rotas HTTP.

O plugin continua Superadmin-only no Dashboard: o Core tem de restringir capabilities sem tratar o papel isolado como delegação de ação. A resolução de alvo administrativa para mutações ainda requer política Core OAuth-bound/`resource_authorization` que autorize conta e refs fora dos parâmetros. A API de referência typed resource não equivale à validação de associação do inventário local. Nenhuma ação está ativa no manifesto nem no catálogo operacional.

Cada ação tem um contexto de conta por invocação. Associação altera apenas a conta selecionada e exige que a política Core possa autorizar a referência e a conta alvo administrativa; o handler não aceita um ID de conta como parâmetro. O broker precisa suportar esse modo Superadmin antes da ativação.

Não contornar estas lacunas com IDs de ator/conta não verificados, CSV, contexto sintético, permissões locais ou chamadas diretas ao Core. Nenhuma ação está no manifesto ou registada no lifecycle; manter assim até o Core publicar o contrato final e aprovar scope Superadmin e contexto-alvo.

## Validação vertical atual

`tests/test_assistant_inventory_actions_core_candidate.py` corre com `ATLAS_ASSISTANT_ACTIONS_CORE` apontado para a worktree candidate. O teste cria um `PluginManager` e `PluginSource` temporários com aprovação explícita de leitura, usa o handler real de `build_read_action_handlers`, obtém bearer OAuth sintético pelo Core, descobre a ação no endpoint REST e percorre o SDK MCP `tools/list`/`tools/call`. A resposta A contém apenas o servidor sintético A; após seleção B guardada no Core, pesquisa devolve apenas B e não encontra A. O teste de schemas candidate continua a validar as 32 declarações de mutação no parser Core. Nenhum recurso DEV é consultado ou alterado.

O mesmo harness exercita `server.create` num inventário SQLite descartável: catálogo MCP → chamada `awaiting_confirmation` → página Core de confirmação → POST com sessão autenticada e CSRF → `assistant_actions_execute_approved` no MCP → criação local, audit outbox, Registry outbox e recibo atómico. A repetição direta do handler retorna o mesmo ID com `replayed=true`, sem segunda linha/outbox/auditoria; a repetição da chamada MCP original retorna `completed`, `replayed=true` e um `result_digest`, também sem segundo efeito. Expiração invalida a confirmação e a revogação OAuth bloqueia UI/execução.

O caminho de criação de servidor foi refatorado para a façade `InventoryApplication`: a rota HTTP e o handler `server.create` usam `create_server()`, que valida Superadmin e contas, exige contexto de ação Core ativo na chamada MCP, grava mutation+recibo/outboxes localmente e tenta auditoria/Registry depois do commit. O teste vertical passa uma confirmação Superadmin sintética e uma política RA host-owned de fixture; isso não aprova a política no host real. As outras rotas ainda não foram refatoradas para esta façade, os quatro reads não partilham a aplicação HTTP, e as outras mutações não têm paridade. Logo a prova é restrita a `server.create`; não implica equivalência geral.

O manifesto real continua sem `assistant_actions` e o plugin não regista handlers no lifecycle. Nenhuma destas ações está disponível no host. A ativação continua bloqueada até revisão/publicação do contrato Core, política host-owned real e paridade de cada operação que se pretenda disponibilizar.

## Gate de autorização para reutilização

O broker Core candidate revalida o grant Superadmin antes de chamar um handler `operation=admin`, mas passa ao handler `ActionPrincipal` e um único `ClientContext` da conta ativa; não fornece um objeto de grant verificável nem a lista de contas cobertas pela autorização. Isto é insuficiente para reproduzir com segurança ações globais do inventário: `update`/`archive` alteram um recurso partilhado e `associate_account` pode adicionar/remover uma associação entre contas. A referência Registry tipada é validada para a conta ativa, não prova autorização nas outras contas afetadas.

Antes de habilitar mutações, a política Core tem de impor operação administrativa para o plugin Superadmin-only e oferecer ao application service uma decisão/referência host-owned que cubra o recurso e todas as contas cujo estado possa mudar. Para associação entre contas, a autorização deve cobrir explicitamente recurso, conta de origem e conta destino. Até esse contrato e o after-commit retry de audit/Registry estarem disponíveis, handlers mutáveis devem permanecer não registados; não basta verificar `identity.role`, receber `account_id` ou usar `resource_check` na conta selecionada.

## Fixtures descartáveis e testes de aceitação

Usar SQLite temporária, contas sintéticas `acct_a`/`acct_b`, Registry falso fiel à API host e identidade Superadmin de teste. Nunca usar inventário DEV real.

- descoberta só mostra ações aprovadas, plugin/serviço ativos e permissões atuais;
- Superadmin sem entitlement, cliente autenticado, conta não concedida e recurso de outra conta são recusados;
- valores desconhecidos, schema extra, ID local vs Registry trocado e associação a host/conta incompatível são recusados;
- confirmação em falta, expirada, reutilizada, com payload diferente ou após revogação de grant não executa escrita;
- retry com mesma chave/payload não duplica; chave igual com payload alterado dá conflito; concorrência não duplica;
- falha após mutação/outbox deixa estado recuperável e não reporta sucesso prematuro;
- arquivar publica revogação apenas para as contas alvo; recurso partilhado de outra conta mantém a sua referência;
- respostas e auditoria omitem paths privados, hostname/IP administrativos, SSH fingerprint, secrets, prompts e payload integral;
- Dashboard e handler de ação chamam a mesma operação de aplicação; teste de contrato confirma que os handlers não emitem SQL nem acedem ao Registry por APIs internas.

## Próximo gate

Atlas deve rever/publicar o contrato/broker, catálogo e dispatch OAuth/MCP, confirmação humana, política Superadmin e seleção de conta-alvo externa aos parâmetros. Depois disso, refatorar/testar cada operação restante através da façade antes de declarar handlers. A versão atual fica local, sem wheel/deploy.
