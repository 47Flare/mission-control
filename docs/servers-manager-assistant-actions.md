# Servers Manager — contrato candidato de ações operacionais

## Estado e base

Este documento prepara a integração do plugin com `assistant_actions`, protocolo-neutral e mediada pelo Core. Branch de trabalho do plugin: `feature/servers-manager-assistant-actions` (a tranche de mutações está em `33123ec`). Contratos revistos: Plugin Contract v1.0, Core API 1.1.0 e `PLUGIN_ASSISTANT_ACTIONS_EXPERIMENTAL.md`. A validação vertical mais recente usou o candidato Core local `feature/mission-control-mcp-operations` em `177eecd`; essa worktree estava em evolução e não representa uma release publicada.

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

Implementadas e testadas localmente, mas desativadas no manifesto, quatro ações de leitura por conta:

| ID local | Operação OAuth | Contexto | Parâmetros/resposta |
|---|---|---|---|
| `inventory.summary` | `read` / `mcp:read` | conta selecionada pelo Core | flag de arquivo; contagens por tipo/estado |
| `inventory.search` | `read` / `mcp:read` | conta selecionada pelo Core | pesquisa/filtros; até 100 projeções mínimas |
| `resource.get` | `read` / `mcp:read` | conta selecionada pelo Core | tipo + `local_id`; detalhe sanitizado |
| `resource.relationships` | `read` / `mcp:read` | conta selecionada pelo Core | tipo + `local_id`; relações navegáveis locais |

Os handlers recebem o `ClientContext` resolvido pelo Core fora dos parâmetros e filtram novamente pela associação explícita a `access_account_id`. As projeções distinguem `local_id` de `registry_resource_id`, omitem paths, hostname/IP administrativos e fingerprint SSH; `local_outbox_state` não afirma disponibilidade efetiva no Registry. O lifecycle só foi exercitado num `PluginManager` descartável com manifesto candidato e allowlist host-owned de teste; o manifesto real continua sem declarações e sem registo.

Há 32 declarações e handlers de mutação candidatos em `assistant_action_mutations.py` (create/update/archive/associate_account para `server`, `virtual_machine`, `container`, `hosting`, `site`, `directory`, `database_service` e `database`). Usam as operações existentes do store, referências tipadas do Registry e contexto da conta resolvido pelo Core. Não estão no manifesto, não são registados e não podem ser invocados pelo host.

| Grupo | Ações | Risco/efeito | Resolução de alvo |
|---|---|---|---|
| Descoberta | `inventory.summary`, `inventory.search`, `resource.get`, `resource.relationships` | baixo/read | contexto de conta autorizado e referências locais explicitamente rotuladas |
| Inventário | `*.create`, `*.update`, `*.archive`, `*.associate_account` para servidor, VM, container, alojamento, site, diretório, serviço BD e base | write/delete/admin; confirmação obrigatória | IDs Registry tipados nos parâmetros; IDs locais apenas dentro do adaptador |

`archive` é soft archive e enfileira revogação; não executa operações remotas. A associação altera apenas a conta escolhida pelo Core e preserva as associações existentes. O store valida novamente hosts, relações, contas e dependências. O handler de diretório aceita path como input administrativo, mas nunca o devolve; endpoints de serviço BD, IPs, SSH e fingerprints não são editáveis por estas ações candidatas.

## Autoridade, contexto e permissões

- A identidade do ator, papel Superadmin, grants/denies, estado do pacote/plugin, serviço e permissão são derivados e revalidados pelo Core; não são parâmetros de ação.
- O plugin declara capacidades próprias específicas, candidatas: `servers-manager:inventory.read`, `servers-manager:inventory.write`, `servers-manager:inventory.archive`, `servers-manager:inventory.associate`. Os IDs finais dependem de aprovação Core/catálogo.
- A chave declarativa existente `servers-manager.inventory` continua sendo serviço oferecido; não concede permissões nem entitlement por si só.
- Uma conta-alvo é contexto/objeto autorizado pelo Core, nunca uma asserção de autoridade do modelo. O handler valida cada ID pelo `core.account_directory` e resolve o contexto oficial pelo `core.account_context` imediatamente antes da operação.
- Referências Registry e IDs locais são distintos. Entrada e saída devem indicar explicitamente `registry_resource_id` e `local_id`; nunca converter um no outro por formato ou inferência.
- O browser/dashboard e o MCP devem chamar a mesma camada de operações do plugin, que por sua vez usa `InventoryStore` e os mesmos ports de sincronização/auditoria. Não duplicar SQL nem lógica de associação nos handlers MCP.

## Idempotência, confirmação e auditoria necessárias

O schema SQLite do plugin foi aditivamente atualizado de 5 para 6 com `assistant_action_receipts`. `InventoryStore.execute_idempotent_action()` abre `BEGIN IMMEDIATE`, executa os métodos de negócio existentes usando uma ligação partilhada cuja operação inner commit/close é suprimida, e grava o recibo/result JSON antes do único commit. Mutação, auditoria local, Registry outbox e recibo são confirmados ou revertidos juntos. A chave persistida é um digest composto por ator/conta/ação/idempotency key; o payload tem hash e o resultado fica limitado a 32 KiB.

O ledger Core continua responsável por confirmação one-shot e estados de execução. O recibo do plugin fecha a atomicidade de negócio local; não substitui nem concede autorização Core:

1. Core emite confirmação one-shot curta, ligada ao ator autenticado, ação/versão, conta-alvo, refs, parâmetros canónicos e chave de idempotência; a UI apresenta o efeito exato. Um parâmetro booleano `confirm` não conta.
2. No handler, revalidar principal, autorização, entitlement, composição, conta, associações e relações; consumir a confirmação atomicamente.
3. Na mesma transação SQLite que aplica a operação e incrementa/enfileira Registry/audit outbox, o plugin insere recibo com hash de payload e resposta sanitizada. Mesma chave+payload devolve resultado anterior; mesma chave com payload diferente dá conflito. Uma falha ao enfileirar Registry reverte mutação, auditoria e recibo; retry pode executar novamente. O estado pendente da outbox continua a indicar sincronização local recuperável.
4. Persistir auditoria Core de início/resultado e usar o audit outbox do plugin existente. Registar IDs pseudonimizados, ação, estado e correlation ID; omitir parâmetros livres, paths, prompts, secrets e payloads completos.

O Core ainda precisa ligar a aprovação humana ao dispatch final, revalidar identidade/conta/permissão/recurso e manter idempotency key estável nos retries.

## Limitações e gates atuais

O broker Core em edição na worktree `mission-control-mcp-operations` aceita `operation`, OAuth scope, serviço, `result_schema` e `format=resource_ref`, e o teste de contrato parseia as 32 declarações candidatas. Isso ainda não é contrato publicado/revisto para DEV.

O Core candidate foi exercitado localmente com este handler: manifesto/allowlist de teste → registo pelo `PluginManager` → catálogo OAuth REST → projeção `tools/list` do SDK MCP → `tools/call` → rota Core → resposta do InventoryStore sintético. O teste comprova isolamento A/B com OAuth client e conta ativa guardada no host, sem `target_account_id` no broker. Isto valida integração contratual candidata, não uma release aprovada nem deployment DEV. A API de referência typed resource continua a ser validada separadamente; as quatro ações atuais de leitura usam `local_id` e o handler revalida pertença à conta no store.

O plugin continua Superadmin-only no Dashboard: o Core tem de restringir capabilities sem tratar o papel isolado como delegação de ação. A resolução de alvo administrativa para mutações ainda requer política Core OAuth-bound/`resource_authorization` que autorize conta e refs fora dos parâmetros. A API de referência typed resource não equivale à validação de associação do inventário local. Nenhuma ação está ativa no manifesto nem no catálogo operacional.

Cada ação tem um contexto de conta por invocação. Associação altera apenas a conta selecionada e exige que a política Core possa autorizar a referência e a conta alvo administrativa; o handler não aceita um ID de conta como parâmetro. O broker precisa suportar esse modo Superadmin antes da ativação.

Não contornar estas lacunas com IDs de ator/conta não verificados, CSV, contexto sintético, permissões locais ou chamadas diretas ao Core. Nenhuma ação está no manifesto ou registada no lifecycle; manter assim até o Core publicar o contrato final e aprovar scope Superadmin e contexto-alvo.

## Validação vertical atual

`tests/test_assistant_inventory_actions_core_candidate.py` corre com `ATLAS_ASSISTANT_ACTIONS_CORE` apontado para a worktree candidate. O teste cria um `PluginManager` e `PluginSource` temporários com aprovação explícita de leitura, usa o handler real de `build_read_action_handlers`, obtém bearer OAuth sintético pelo Core, descobre a ação no endpoint REST e percorre o SDK MCP `tools/list`/`tools/call`. A resposta A contém apenas o servidor sintético A; após seleção B guardada no Core, pesquisa devolve apenas B e não encontra A. O teste de schemas candidate continua a validar as 32 declarações de mutação no parser Core. Nenhum recurso DEV é consultado ou alterado.

O mesmo harness exercita `server.create` num inventário SQLite descartável: catálogo MCP → chamada `awaiting_confirmation` → página Core de confirmação → POST com sessão autenticada e CSRF → `assistant_actions_execute_approved` no MCP → criação local, audit outbox, Registry outbox e recibo atómico. A repetição direta do handler retorna o mesmo ID com `replayed=true`, sem segunda linha/outbox/auditoria; a repetição da chamada MCP original retorna `completed`, `replayed=true` e um `result_digest`, também sem segundo efeito. Expiração invalida a confirmação e a revogação OAuth bloqueia UI/execução.

Este vertical exercita apenas o dispatcher candidate com um `PluginSource` de teste e o handler transacional do plugin. **Não demonstra paridade com o workflow das rotas administrativas.** Atualmente os handlers candidatos invocam `InventoryStore` diretamente: não passam pelo `_identity()` Superadmin das rotas, pela validação de contas `validate_accounts()`/`AccountContext`, nem pelo `flush_audit()` e `sync_*` pós-commit. Também não recebem prova host-owned de Resource Authorization Superadmin vinculada à família OAuth; o cenário OAuth client sintético não satisfaz esse requisito. O manifesto real mantém-se sem `assistant_actions` e o plugin não regista estes handlers. Esta integração permanece desativada até rotas e handlers usarem a mesma façade de aplicação, com contexto Core autorizado, validação comum, sincronização pós-commit recuperável e testes de paridade; não tratar a outbox persistida como Registry já sincronizado.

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

Atlas deve rever/publicar o contrato/broker, catálogo e dispatch OAuth/MCP, confirmação humana, política Superadmin e seleção de conta-alvo externa aos parâmetros. Depois disso, integrar as declarações aprovadas ao manifesto e repetir os testes de leitura e mutação A/B. A versão atual fica local, sem wheel/deploy.
