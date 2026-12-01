# Servers Manager — contrato candidato de ações operacionais

## Estado e base

Este documento prepara a integração do plugin com `assistant_actions`, protocolo-neutral e mediada pelo Core. Base de código: branch `feature/servers-manager` em `f1cdf20cccd639badb6f24607fcc0b6e40dfaf3e`. Contratos revistos: Plugin Contract v1.0, Core API 1.1.0 e `PLUGIN_ASSISTANT_ACTIONS_EXPERIMENTAL.md` da branch Atlas `feature/atlas-assistant-action-contracts` em `3e2c90b29d0a54ce0ca64cb2ffcd7c1e7d21d9b3`.

O broker ainda é experimental: não há dispatch HTTP/MCP, confirmação persistente nem idempotência operacional. O Servers Manager continua exclusivo do Superadmin. Este documento não declara ações ativadas nem autoriza publicação.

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

## Catálogo de operações proposto

IDs são candidatos locais; o Core qualifica-os com `servers-manager.` e o host aprova cada ID. Reads não necessitam de confirmação. Toda a escrita exige confirmação explícita do Core. Arquivar é soft archive de metadados e revoga a publicação Registry; não apaga serviços reais.

| Grupo | Ações | Risco/efeito | Resolução de alvo |
|---|---|---|---|
| Descoberta | `inventory.summary`, `inventory.search`, `resource.get`, `resource.relationships`, `registry.status` | baixo/read | contexto administrativo e referências canónicas/local explicitamente rotuladas |
| Servidores | `server.create`, `server.update`, `server.archive` | médio ou alto/write; confirmação | `local_id` para alteração; campos validados pelo store |
| Instâncias | `instance.create`, `instance.update`, `instance.archive` | médio ou alto/write; confirmação | tipo VM/container e host validado pelo store |
| Alojamentos/sites | `hosting.create/update/archive`, `site.create/update/archive` | médio ou alto/write; confirmação | host e alojamento existentes; relações revalidadas |
| Diretórios | `directory.create/update/archive` | alto/write; confirmação | caminhos são metadados privados; nunca devolver ao MCP sem necessidade/autoridade explícita |
| Bases | `database_service.create/update/archive`, `database.create/update/archive` | médio ou alto/write; confirmação | referências locais e relações site/serviço revalidadas |

`archive` e alterações de associações que revoguem acesso/Registry devem ser apresentados ao operador com efeito e recursos afetados antes da confirmação. Associação multi-conta deve ser operação explícita; o inventário não assume que uma instância herda todas as contas do host.

## Autoridade, contexto e permissões

- A identidade do ator, papel Superadmin, grants/denies, estado do pacote/plugin, serviço e permissão são derivados e revalidados pelo Core; não são parâmetros de ação.
- O plugin declara capacidades próprias específicas, candidatas: `servers-manager:inventory.read`, `servers-manager:inventory.write`, `servers-manager:inventory.archive`, `servers-manager:inventory.associate`. Os IDs finais dependem de aprovação Core/catálogo.
- A chave declarativa existente `servers-manager.inventory` continua sendo serviço oferecido; não concede permissões nem entitlement por si só.
- Uma conta-alvo é contexto/objeto autorizado pelo Core, nunca uma asserção de autoridade do modelo. O handler valida cada ID pelo `core.account_directory` e resolve o contexto oficial pelo `core.account_context` imediatamente antes da operação.
- Referências Registry e IDs locais são distintos. Entrada e saída devem indicar explicitamente `registry_resource_id` e `local_id`; nunca converter um no outro por formato ou inferência.
- O browser/dashboard e o MCP devem chamar a mesma camada de operações do plugin, que por sua vez usa `InventoryStore` e os mesmos ports de sincronização/auditoria. Não duplicar SQL nem lógica de associação nos handlers MCP.

## Idempotência, confirmação e auditoria necessárias

O outbox Registry já possui gerações/retries recuperáveis, mas métodos de criação do store geram IDs novos e não aceitam chave de idempotência. A confirmação do broker atual vincula ator, conta, ação/versão, hash canónico dos parâmetros, recurso e idempotency key, mas o único store fornecido é em memória para testes.

Para escrita MCP segura, falta contrato Core/Plugin de receipt persistente e atómico com a mutação e a outbox:

1. Core emite confirmação one-shot curta, ligada ao ator autenticado, ação/versão, conta-alvo, refs, parâmetros canónicos e chave de idempotência; a UI apresenta o efeito exato. Um parâmetro booleano `confirm` não conta.
2. No handler, revalidar principal, autorização, entitlement, composição, conta, associações e relações; consumir a confirmação atomicamente.
3. Na mesma transação SQLite que aplica a operação e incrementa/enfileira Registry/audit outbox, inserir receipt `(idempotency_key, action_id, payload_hash, result_ref, state)`. Mesmo key+hash devolve resultado anterior e retoma outbox pendente; mesma key com hash diferente responde conflito.
4. Persistir auditoria Core de início/resultado e usar o audit outbox do plugin existente. Registar IDs pseudonimizados, ação, estado e correlation ID; omitir parâmetros livres, paths, prompts, secrets e payloads completos.

O Core deve definir quem gera/escopa a chave e a sua retenção. O plugin não declara retry-safe antes do receipt atómico estar implementado e testado.

## Lacunas concretas do contrato atual

O branch Core candidato `feature/atlas-assistant-action-contracts` `3e2c90b` só aceita scope `user`, `account` ou `resource`; o broker exige `ClientContext` para `account/resource`. O inventário atual é Superadmin-only, sem cliente ativo. O schema de parâmetros aceita apenas escalares, não listas de `account_refs`, `site_refs` ou outras relações. O contrato não especifica uma seleção explícita de conta-alvo para um Superadmin, autorização em lote, nem o formato de resposta/receipt persistente. O dispatch MCP/HTTP, confirmação persistente e idempotência Core também continuam ausentes.

Não contornar estas lacunas com IDs de ator/conta não verificados, CSV, contexto sintético, permissões locais ou chamadas diretas ao Core. A superfície de plugin aguarda o scope administrativo host-owned e os parâmetros estruturados do contrato transversal antes de publicar declarações executáveis.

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

Atlas/MCP deve publicar o contrato protocol-neutral que defina scope Superadmin/admin, conta-alvo validada, schema estruturado limitado para arrays/refs, interface de ação do handler, confirmação/receipt persistentes e o dispatch MCP dinâmico. Depois disso, o plugin liga ações aprovadas à sua camada de operações partilhada e acrescenta testes de ciclo completo.
