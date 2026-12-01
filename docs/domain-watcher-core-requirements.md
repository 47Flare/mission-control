# Domain Watcher — requisitos do Core e do Registry

## CONSOLIDATION 06 — estado do importador e integração host-owned (01-12-2026)

### Implementado no plugin (local, sem ativação)

- Plano de importação estável, ligado ao snapshot/checksum e aos watermarks; apenas inserções aditivas de domínios sem colisões.
- Importação transacional em `core.plugin_storage` fornecido ao plugin, com estado durável, sidecars para desafios/ownership/relações e histórico em blocos; nunca usa Resource Registry como base operacional.
- Readback após persistência e evidência com hashes/contagens, rollback condicionado a paridade do readback e ausência de dependentes, retry idempotente e recuperação de interrupção apenas se nenhuma linha parcial existir.
- Freeze durável impede writers e unfreeze enquanto uma importação estiver ativa. Provider de leitura limita os dados por conta/serviço e exige contexto tipado emitido pelo host após autorização.
- UI Domainer: pesquisa/filtros por domínio, conta, visibilidade e classificação; classificação explícita para novos domínios.

### Obrigatório no Core/host antes de qualquer import ou cutover

1. Rever e publicar o contrato candidate `core.domain_migration` V2; registar a porta na allowlist e compô-la apenas na instância verificada/ativa do plugin.
2. Host interrompe/draina writers, emite ACK de freeze e impede outros produtores Core durante snapshot/import/parity; revalida conta, serviço, plugin, ator e autorização em cada operação administrativa.
3. Implementar no host callback de verificação que invoca `DomainWatcherPlugin.verify_import(operation_id, snapshot_id, plan_digest)` na distribuição verificada e valida `DomainImportVerifierEvidence` contra manifesto, checksum do snapshot e ambos os watermarks. O callback não é endpoint do plugin.
4. Publicar o provider de leitura por uma porta Core formal que constrói `HostAuthorizedDomainContext`; os tipos internos do plugin não constituem contrato SDK público nem podem ser instanciados a partir de request não confiável.
5. Resolver/rever crosswalks com referência e decisão auditada do host. Até isso existir, candidatos que exijam revisão manual ou crosswalk não podem ser aprovados; não há modo de os ignorar.
6. O host controla a transição de autoridade/cutover e a remoção de legacy reads. O plugin não expõe nem executa cutover, não pode confirmar parity global e não liberta sozinho os writers do Core.

### Estado e limites

Esta branch contém preparação local, não uma integração operacional publicada. A API candidate recebida de Core não é contrato ativo. Nenhuma operação de importação foi executada contra dados DEV; nenhum port foi allowlisted, nenhum cutover/retirement ocorreu. A UI de migração e aprovações não é exposta a clientes. A aprovação local não resolve uma autorização Core nem substitui revisão humana. O relatório [`domain-consolidation-06.md`](domain-consolidation-06.md) regista testes e handoff.

## CONSOLIDATION 04 — contrato `core.domain_migration` candidate

O adapter Domainer implementa o schema V1 candidate da branch `feature/domainer-consolidation-03` @ `bc701160668416bc432389fc997435300296dceb`, mas a porta não está publicada/aprovada nem na allowlist `PluginSource.port_keys`. O código não altera catálogo/Core e funciona sem a porta; não a compor no host sem revisão.

O writer local persiste freeze e ACK depois de drenar transações. As seis secções, ordinais, counts, checkums, validade e watermarks são verificadas antes do dry-run. O dry-run preserva `core_ownership_events` e `registry_audit` em memória e não chama `report_parity`, `stage_crosswalk`, import ou retirement. Há bloqueio de semântica no candidate: `report_parity` aceita checksum sintaticamente válido sem diferenciar plano vs pós-import e retirement apenas exige campo não vazio. Nenhuma paridade/cutover pode ser reportada até correção do contrato. Ver [`domain-consolidation-04.md`](domain-consolidation-04.md).

## CONSOLIDATION 02 — export Domain Ownership necessário (01-12-2026)

O Domainer não pode consolidar o inventário Core por leitura SQLite. `core.domain_ownership` é read-only, scoped por conta e sem cursor de snapshot completo; não expõe o hash/convenção dos desafios pendentes nem todos os campos/crosswalks necessários para reconciliação. Requer-se um export administrativo host-owned, autenticado/auditado, paginado e consistente, conforme [`domain-consolidation-02.md`](domain-consolidation-02.md). O Core conserva responsabilidade por autorização e auditoria; o Domainer só assume a autoridade funcional de escrita após import validado e cutover sem writers concorrentes.

O dry-run candidate falha fechado em snapshots incompletos, emite relatório sanitizado por HMAC e planeia apenas inserts sem transferências. A outbox/auditoria Core permanece no Core. A relação Registry existente continua a ser `domain-watcher.domain.hosted_on`; não se substitui o inventário pelo Registry. A interface de export, freeze/lock, crosswalk completo de refs e cutover continuam bloqueios Atlas.

## MC-DOMAIN-LOGS-01 — contrato oficial confirmado (28-11-2026)

A release ativa consultada pelo fluxo MC-DEVOPS-01 é `atlas-mc-logs-02-a4c7ea7` (commit `a4c7ea7ed1ae4c467b48a502dd9a3bfa2dbe7cd5`), com Core/worker ativos, health 200 e Domain Watcher 0.2.5 aplicado. O contrato normativo é `docs/core/PLUGIN_AUDIT_LOG_CONTRACT_V1.md` na branch `feature/mc-logs-02` do Core, commit `e343230441e9cad51b2150ab906e6545212dd2de`.

O SDK oficial fornece `context.services.audit.emit(event, fields)` durável e `emit_log(event, fields)` técnico best-effort. A origem do plugin, ator, contexto de conta e correlation ID são resolvidos pelo Core. O plugin só envia os campos tipados aceites (`category`, `result`, `severity`, `reason_code`, `metadata`) e metadados allowlisted. Não é necessária alteração nem API adicional do Core.

### Eventos emitidos pelo candidato 0.2.6

| Evento | Stream | Condição |
|---|---|---|
| `domain-watcher.incident.opened` | audit | Incidente confirmado após o limiar de falhas |
| `domain-watcher.incident.resolved` | audit | Incidente recuperado após o limiar de sucessos |
| `domain-watcher.domain.state_changed` | log | Alteração efetiva do estado do monitor/domínio |
| `domain-watcher.probe.failed` | log | Probe OFFLINE ou falha de transporte/DNS/TLS |
| `domain-watcher.configuration.changed` | audit | Alteração de domínio, monitor, preferência, manutenção ou associação |
| `domain-watcher.operation.denied` | audit | Recusa explícita de role/contexto dentro de handler do plugin |
| `domain-watcher.operation.failed` | log | Operação de Resource Registry falhou |
| `domain-watcher.event.delivery_failed` | log | Sink durável ou publisher Core Events reportou falha |

Os eventos de estado e probe são técnicos (`emit_log`), com semântica best-effort definida pelo Core. Falhas normais de verificação não carregam texto de exceção; a razão técnica só é mapeada para códigos estáveis allowlisted. IDs são hashes curtos em `resource_hash`; URLs, FQDN, account IDs, payloads e segredos não são incluídos. Recusas de política tratadas pelo middleware Core permanecem da responsabilidade da auditoria do Core e não são duplicadas pelo plugin.

Notificações N01 continuam a usar `context.events` e a outbox de notificações existente; auditorias não são reenviadas por esse publisher. Não há entrega de email pelo plugin.

### Validação e bloqueios desta release candidata

59 testes focados passaram no ambiente sintético: sequência de incidente/recuperação, separação entre auditoria e notificações, retry após falha de entrega, esquemas MC-LOGS-02, sucessos normais sem logs, `UNKNOWN` sem incidente, configuração, recusa e falha de escrita auditável. A suite completa passou com 1.166 testes e 17 ignorados antes do teste adicional de retry, validado depois no conjunto focado. O candidato 0.2.6 está publicado na branch, mas não instalado: o helper oficial falhou a reconstrução porque procura `pyproject.toml` na raiz do repositório em vez de aceitar `domain_watcher/`. Aceitação live e consulta Superadmin da Central Logs continuam pendentes até o helper apoiar subdiretórios e o deploy for repetido pelo fluxo oficial. Não falta contrato MC-LOGS-02 no Core.

## MC-PLUGIN-AUTONOMY-01 — atualização DEV (26-11-2026)

Verificação read-only no Plugin Manager oficial `mc.47flare.com`: versão atual 0.2.4, Current/Desired/Applied = Active. A wheel 0.2.5 é apenas candidata local (SHA-256 `ebeef7c1469c0b67a7ca80c66a574998a74d9a64ba816b0e39ce3a6410f047ba`). Não instalar sem aprovação do hash/catálogo host-owned, confirmação da release e do lock concorrente, backup e executor host autorizado.

### Contrato operacional mínimo para autonomia de instalação

Isto não é uma capability de runtime do plugin nem justifica API privada no Core. É um requisito de operação host-owned ainda não demonstrado neste ambiente:

1. Um lock exclusivo de deploy observável, com owner/lease/expiração e verificação de nenhuma operação concorrente; o procedimento de instalação consultado não define esse lock.
2. Uma identidade delegada, auditada e de privilégio mínimo para o artefacto `47flare-domain-watcher` aprovado (staging offline com hashes, backup consistente dos stores que o host vá alterar, edição restrita da respetiva entrada privada do catálogo, pedido de lifecycle pelo Manager e restart apenas da unidade standalone). Não conceder SSH root geral nem acesso a outros plugins/serviços.
3. Snapshot verificável da release Core ativa, distribuição/hash instalados e estados Current/Desired/Applied; composição nova e plano de rollback testável antes de encerrar o lock.

O operador local `node1.ps1` disponível usa autenticação `root` e shell SSH arbitrário; não foi invocado por não satisfazer o requisito de privilégio mínimo. A rota pública antiga `47flare.com/dashboard/admin/plugins` devolveu 404; o Manager foi confirmado no host correto `mc.47flare.com`. Não houve instalação, backup operacional ou restart. A captura da página ativa não mostra o Dashboard Shell; validar menu/pesquisa/dock após a publicação da candidata 0.2.5.

## Situação atual DW-10 — 15-11-2026

Estado DW-10 em 15-11-2026: wheel `0.2.4`, SHA-256 `9818b3bcb451aa4e6c406958dee618dff6385f02144edafbb69c2097b47f3d40`, instalada pelo fluxo aprovado e Current=Desired=Applied=Active. Core API 1.1.0. O manifesto passou a declarar quatro policies `in_app`; porém a composição aprovada não entrega `context.events` ao worker. A sequência real abriu e recuperou incidente; os dois eventos correspondentes continuam na outbox do plugin, e a vista administrativa N01 mostra zero eventos recebidos. A integração de notificação não está operacional.

### Contratos obrigatórios e disponibilidade

| Capacidade | Contrato mínimo | Estado em código/Atlas |
|---|---|---|
| Store durável | Handle `core.plugin_storage` scoped ao plugin; transações atómicas, migrações versionadas, recuperação pós-restart, isolamento e erros explícitos | Confirmado em DEV pela criação do domínio/monitor e recuperação do histórico de dez resultados após restart do worker. Não foi feito restart do processo Core nesta missão. A SQLite privada não é composta ao mesmo tempo. |
| Scheduler supervisionado | `periodic_tasks` + `context.register_periodic_task`, intervalo 60 s, exclusão de sobreposição, timeout, recuperação e shutdown | Ciclos periódicos persistidos em DEV; o restart oficial retomou o callback. Com endpoint que excede o timeout, heartbeat/history ficaram sem avançar apesar de `plugin_task_finished` tardio; ver DW-09. Confirmar no Core os limites/semântica de timeout por tarefa e garantir falha observável, sem perda de resultado nem starvation do ciclo seguinte. |
| Diretório/contexto de contas | `core.account_directory.list_active/exists` e `core.account_context(account_id)` para confirmar serviço e escopo | Confirmado no runtime: a conta sintética de auditoria com associação ativa `domain-watcher.domains` apareceu no seletor, o domínio foi associado e a associação foi mantida no restart do worker. Não se criou diretório paralelo. |
| Resource Registry | `context.resources.register/update/invalidate/discover/relate/unrelate` e resolução de serviço autorizada; tipo `domain` e relação allowlisted | Recurso `domain` de `example.com` publicado após associação oficial à conta sintética; Dashboard mostra `Resource Registry: Sim`. Não guardar monitor, incidentes, resultados ou outbox no Registry. |
| Event publisher/dispatcher N01 | `core.events` exposto pelo host, `context.events.emit(event_type,payload,idempotency_key)`; worker inclui `account_id`/`service_id`; políticas `notification_events` aprovadas | O manifesto 0.2.4 declara quatro policies `in_app` e payload/contexto compatíveis. O worker produz transições e mantém eventos pendentes; a allowlist de capabilities atual não expõe `core.events`, pelo que o painel N01 recebeu zero eventos. Requer atualização pelo fluxo oficial do catálogo; não alterar catálogo/Core diretamente. Email não é declarado nem emitido. |
| Definições administrativas | Provider de configuração do plugin; `get()` scoped por plugin; formulário Superadmin com CSRF e gravação durável | Configuração das três URLs e timeout guardada pelo formulário oficial Superadmin; os três controlos ficaram saudáveis durante os ciclos HTTP confirmados. |

### Pedidos concretos ao responsável Core/integração

1. **Sem alteração de Core pedida para storage, contas, scheduler ou Registry v1.** Wheel 0.2.1, armazenamento, tarefa periódica, associação à conta sintética e publicação `domain` foram exercitados no DEV.
2. **Obrigatório — allowlist oficial de capability:** manter a release N01 e atualizar a composição/catalog entry aprovada do `domain-watcher` para expor `core.events` no processo web/worker segundo o contrato `PluginContext.events`. Depois de reiniciar pela via oficial, verificar no worker aceitação idempotente e no painel N01 os eventos `incident.opened`/`incident.recovered`. Os eventos atuais mantêm-se pendentes na outbox do plugin para reprocessamento; não apagar nem duplicar. Não alterar catálogo no filesystem nem Core manualmente.
3. **Validação runtime N01 (pendente):** após a allowlist, confirmar resolução de destinatários, preferências, mutes e revogação através do dispatcher oficial. A policy disponibiliza apenas `in_app`; email permanece desativado. O plugin aplica `notifications_suppressed` para manutenção/mute administrativo local e falha fechado na leitura da preferência administrativa sem interromper probes.
4. **Health do scheduler (melhoria, não bloqueio):** se o Core puder expor estado do processo, tarefa registada, último sucesso/erro e próximo ciclo por API host-only, fornecer interface somente leitura para status admin. Até lá a UI declara claramente que usa heartbeat de execução do próprio callback, não status nativo do scheduler.
5. **Resource Registry/serviço de domínio:** resolvido para esta demonstração através da associação oficial à conta sintética de auditoria; não foi usada conta de cliente nem associação de Servers Manager. Nenhuma alteração ao Core foi necessária.

Capacidades implementáveis sem contrato novo: máquina de estados, probes HTTP com deadlines totais, proteção de observabilidade, UI, validação SSRF, incidentes, manutenção e publicação através de `context.events`. Preferências individuais e silenciamentos do dispatcher são responsabilidade do Core; o plugin não decide destinatários. A associação provider service/account foi validada para a conta sintética de demonstração; outras associações dependem dos vínculos oficiais do host. Email permanece desativado no âmbito desta missão.

## Referência verificada DW-06

Após o restart de instalação, Core e `47flare-core-plugin-worker.service` apontam ambos para `/opt/47flare-core-standalone/releases/atlas-plugin-infrastructure-1fd3e57/app`. O source define `CORE_API_VERSION = 1.1.0`. O documento normativo instalado descreve armazenamento e scheduler como APIs host e periodic tasks como extensão candidata v1; `feature/atlas-resource-registry` em `b4f8953` não é a tree atual do DEV. O Core não foi alterado nesta missão.

A release disponibiliza `core.plugin_storage` (incluindo `migrate()`), `core.account_context`, `core.account_directory.list_active()`, Resource Registry `resolve_service_id`/`context.resources` e `context.register_periodic_task`. O worker supervisionado está ativo. O pacote `47flare-domain-watcher 0.1.1` está instalado, aprovado no catálogo e descoberto pelo loader com estado `disabled`; o manifesto declara `probe` a cada 60 s. Não há ativação, store inicializada ou ciclos reais. O publisher/outbox oficial de eventos existe, mas não há dispatcher/consumidores nem entrega a destinatários.

## Responsabilidade

O Domain Watcher gere domínios, associação domínio-conta, prova TXT, monitores HTTP/HTTPS, estados/incidentes, preferências e manutenção. Não gere servidores, alojamentos, diretórios, bases de dados ou hierarquia de infraestrutura. A ausência do Servers Manager não deve impedir a gestão local de domínios.

## Contratos obrigatórios — disponíveis

- Persistência por `core.plugin_storage`, handle isolado por plugin. Adapter usa `connect()` e `transaction(mode="IMMEDIATE")`; as migrations são executadas em `initialize`. Dados incluem domínios, contas, hashes/expiração de desafios, monitores, estados, resultados, incidentes, preferências, manutenção, IDs de relações e outbox. SQLite privada fica como fallback explicitamente configurado para compatibilidade DEV; nunca usar simultaneamente nem aceder diretamente a ficheiros/tabelas internos do Core.
- `core.account_context(account_id)` para resolução contextual/autorizada de contas; `core.account_directory.list_active()` para diretório. O adapter valida autorização e falha fechado. O serviço do provider é resolvido por `context.resources.resolve_service_id`; o browser nunca envia `service_id`.
- Resource Registry v1: publicar apenas `domain`, relação `domain-watcher.domain.hosted_on` para tipo `hosting`; leitura/associação dependem das allowlists de scopes do host. O Registry não é base operacional nem provisiona associação conta-serviço.

## Contratos obrigatórios — estado atual

| Capacidade | Necessário para operação | Estado |
|---|---|---|
| Scheduler/supervisor | `periodic_tasks` no manifesto + `context.register_periodic_task`; worker host separado, claims idempotentes, sem sobreposição, timeout, recuperação, shutdown e health | Execução DW-08 confirmada. SDK não oferece health nativo; heartbeat e timestamp da última tarefa são usados pelo plugin. |
| Dispatcher | Consumo do outbox com ack/retry, idempotency key, backoff/dead-letter e resolução autorizada de destinatários | Publisher/outbox oficial existe; dispatcher/consumidores e entrega não existem. Bloqueia apenas entrega de notificações. |
| Política de entrega | Aplicar preferências de utilizador e conta, associação ao monitor/domínio e supressão de janelas de manutenção | O plugin produz eventos/flags; sem dispatcher a entrega não ocorre. Não foram enviados emails. |
| Persistência operacional | Confirmar no host migrations, transações, backup/restore, retenção e recuperação no storage instalado | Domínio, associação, monitor e histórico sobreviveram ao restart do worker; restart do Core e restore não foram testados. |

O worker oficial corre como processo separado, exclui ciclos sobrepostos e executa callbacks declarados com timeout. O handler usa a store scoped e o engine composto pelo plugin. Não se deve apontá-lo à store privada do Core nem criar um segundo caminho de verdade.

## Resource Registry v1

O manifesto declara o tipo `domain` (`fqdn:string`) e a relação `domain-watcher.domain.hosted_on` (`domain` → `hosting`). O host precisa permitir `resource_read_types=["domain","hosting"]` e `resource_read_relations=["domain-watcher.domain.hosted_on"]` conforme a responsabilidade do consumidor. O Domainer não publica `hosting` nem consulta a base de dados de outro plugin. Uma relação só pode ser criada quando o domínio e serviço de origem e o recurso destino estiverem ativos e autorizados na mesma conta.

## Melhorias futuras — não bloqueiam gestão local

- métricas/alertas do host para retenção, backup e saúde da store;
- regiões/redes independentes para controlos de observabilidade;
- pesquisa reversa por FQDN e reconciliação autorizada de relações sem ID guardado;
- canais adicionais após o dispatcher comum ser definido.

## Estado observado

| Área | Implementação | Bloqueio externo |
|---|---|---|
| Domínios, contas e DNS TXT | Implementado; domínio `example.com` criado e associado à conta sintética; não verificado por DNS | A prova TXT ainda requer controlo DNS do titular; não foi alterado DNS |
| HTTP, estados e incidentes | Dez probes reais a `https://example.com/`, todos HTTP 200/ONLINE (90–110 ms); testes simulados exercitam 500/timeouts/incidente/recuperação/UNKNOWN | Nenhum teste de falha real foi feito porque não havia endpoint controlado público disponível |
| Storage | `core.plugin_storage`, migração e transações; domínio, monitor e resultados persistiram após restart do worker | Restart do processo Core e procedimento host de restore não testados nesta missão |
| Account Context/Directory | Conta de auditoria elegível encontrada; associação concluída pela UI oficial e preservada | Nenhum cliente real foi usado; isolamento também coberto em testes |
| Resource Registry | Recurso `domain` de `example.com` publicado por `context.resources`; Dashboard mostra publicado | Relações com hosting não são necessárias para o monitor e não foram criadas |
| Scheduler | Worker systemd ativo; callback `probe` 60 s com ciclos reais, sem reinícios | API não expõe health nativo; a UI usa heartbeat do callback |
| Notificações | Eventos tipados/outbox continuam implementados; nenhum email enviado | Dispatcher, destinatários e entrega real continuam indisponíveis no Core |

Monitorização HTTP periódica operacional para o monitor de demonstração, comprovada com resultado persistido após restart do worker. A entrega de notificações continua pendente e não foi declarada operacional; a tarefa não enviou emails.

## Instalação Atlas DEV DW-06

- Wheel `47flare_domain_watcher-0.1.1-py3-none-any.whl`, SHA-256 `1d583511d75be0dd94e3cd7d8d152bd8e81840b07d60b66e70cf831e7df09769`; hash conferido localmente, no node1 e no CT47000 antes de `pip install --no-index --no-deps`.
- Entrada acrescentada ao catálogo host-owned com `core.plugin_storage`, `core.account_context`, `core.account_directory` e scopes de leitura `hosting`/`domain-watcher.domain.hosted_on`; o JSON original foi preservado numa cópia de segurança host-side. A entrada não ativou o plugin.
- Nota para upgrades: o loader exige `module_name` igual ao módulo completo do `entry_point_value` antes de `:`. A primeira entrada foi rejeitada com `module_name=domain_watcher` embora o entry point fosse `domain_watcher.plugin:create_plugin`; a configuração corrigida usa `module_name=domain_watcher.plugin`, foi validada pelo loader e o Core arrancou. Preservar esta igualdade na geração futura do catálogo.
- Verificação oficial por `create_standalone_app`: source disponível, estado `disabled`, diagnóstico `disabled_by_configuration`. `/core/health` respondeu `200` após restart; worker systemd `active`.
- No reteste autorizado de 14-11-2026, Plugin Manager lista 0.1.1 como instalado/compatível, mas apresenta `Applied=Unknown` e `Pending`; `Enable` está desativado. O mesmo estado apareceu para outros plugins, pelo que o bloqueio é do estado de composição/aplicação do Manager, não do manifesto Domain Watcher. Restart do Core restaurou health 200, mas não corrigiu `Applied=Unknown`. A UI bloqueia a ativação pendente com estado aplicado desconhecido; não foi usada API nem store interna para contornar o Manager.
- Nenhum domínio ou monitor demo foi criado. Navegação, grants, persistência após reinício, worker Domain Watcher e publicação Registry em composição ativa continuam por validar, pois o plugin não pode ser ativado oficialmente enquanto o Manager está nesse estado.

## Validação operacional Atlas DEV DW-07 — 14-11-2026

### Confirmado

- Plugin Manager oficial apresenta `domain-watcher` instalado, compatível, versão `0.1.1`, com `Current=Active`, `Desired=Active` e `Applied=Active`. A interface e navegação do Dashboard estão disponíveis.
- A página `/domain-watcher/` responde, mas declara que adapters de monitorização ou scheduler não estão operacionais; apresenta zero domínios e zero monitores.
- A unidade oficial `47flare-core-plugin-worker.service` está configurada e habilitada, mas falha logo ao compor a aplicação. O journal reproduz: `StandaloneConfigurationError: an approved plugin distribution is unavailable or invalid` em `core.standalone.create_standalone_app`, chamado pelo `core.plugin_worker`.
- A unidade usa como `WorkingDirectory` `/opt/47flare-core-standalone/releases/atlas-ticker-host-allowlist-c5978b5/app`, não a release DEV que serve o Core ativo segundo o estado reportado pelo host (`atlas-domain-watcher-diag-20b39ce`). `ExecStart` chama o módulo `core.plugin_worker` através do venv partilhado. Isto é evidência de divergência entre a composição web e a composição worker; não prova isoladamente se a causa é código de release, catálogo/artefacto aprovado ou configuração do worker.
- Uma tentativa autorizada de `systemctl start` reproduziu a falha e deixou `Restart=on-failure` a reiniciar. O serviço foi parado de imediato para cessar o crash loop. Nenhum ficheiro Core/unidade foi alterado.

### Não executado / sem evidência runtime

Não foi criado `example.com`, monitor ou conta; não se iniciou um ciclo de probe; não se fez restart com dados; não foram confirmados resultados HTTP, latência, histórico, storage/migrations, incidentes, recuperação, outbox nem publicação do recurso `domain`. Não houve consultas DNS, tráfego HTTP para terceiros, alterações DNS ou email. A UI administrativa atualmente visível não contém formulário de criação; a criação disponível no plugin é o handler autenticado `POST /domain-watcher/admin/domains`, e não foi contornado o estado indisponível escrevendo diretamente na store.

### Evidência e pedido ao responsável Core/integração

Reproduzir a composição do worker oficial com a mesma release/artefacto e configuração aprovados pelo Plugin Manager; verificar catálogo de distribuição, `module_name`/entry point e apontamento do `WorkingDirectory`; fazer o worker falhar de forma diagnóstica sem loop agressivo. Depois, confirmar os ports realmente injetados (`core.plugin_storage`, DNS, transport, observability) e `context.register_periodic_task` na composição ativa. A unidade não deve ser alterada pelo plugin. Fornecer ainda uma ação administrativa autenticada para criar domínio de demonstração, ou documentar o fluxo oficial autenticado do endpoint para Superadmin. Depois da correção, repetir validação de persistência, ciclo automático, Registry, isolamento/revogação, incidentes e outbox antes de declarar operação.

O worker permanece parado após a falha. A validação operacional está bloqueada por composição/runtime oficial; Plugin Manager `Applied=Active` sozinho não significa que o worker ou os adapters de domínio estão operacionais.

## Diagnóstico DW-07B — 14-11-2026

### Manifesto e pacote instalados

Inspecionada a distribuição instalada no venv oficial do Core: `47flare-domain-watcher==0.1.1`. O entry point registado é `47flare.core.plugins / domain-watcher = domain_watcher.plugin:create_plugin`; coincide com `manifest.json` (`name=domain-watcher`, `entrypoint=domain_watcher.plugin:create_plugin`). O manifesto instalado declara API `1.1.0`, sem dependências obrigatórias, service `domain-watcher.domains`, permissões `view/add/manage/admin/preferences`, Resource Registry v1 com tipo `domain` e tarefa `probe` a cada 60 s (timeout 30 s). Não foi encontrada incompatibilidade de ID, entry point, dependências, declaração de scheduler ou manifesto que explique por si o estado Disabled.

### Fase da falha e atribuição

O host confirma que web e worker agora usam `/opt/47flare-core-standalone/current/app`, resolvido para `atlas-plugin-worker-composition-c5f0bfc`. O journal do worker mostra `RuntimeError: worker_composition_not_applied` em `_assert_applied_composition`, depois de criar o manager isolado e antes de iniciar polling/agendamento ou executar callbacks. A verificação compara revisão, estado desejado, estado aplicado e estado real do manager; falha fechadamente se diferirem. Portanto, a tarefa não chega a ser agendada nem entra em `DomainWatcherPlugin.initialize`/`MonitorEngine`. Este guard do Core está a impedir corretamente execução sobre uma composição divergente.

Segundo o estado indicado no pedido, Desired é Active, Applied é Disabled e o diagnóstico é `plugin_not_enabled`. Isto é consistente com o guard acima. A sessão do Plugin Manager no browser expirou e devolveu o ecrã oficial de login; não foi possível validar de forma independente a configuração/linha atual nem concluir a transição Applied sem autenticação Superadmin. A distribuição/manifesto não aponta para defeito do plugin; a falha observada está na aplicação da configuração/composição do host. Os ports de storage, DNS, transport, observability, contas e recursos não são exercitados enquanto Applied continuar Disabled; não se pode inferir se estão bem ligados.

### Próximo passo autorizado e ainda pendente

O operador deve autenticar-se no separador aberto. Em seguida, usar o Plugin Manager oficial para reaplicar `domain-watcher` como Active, confirmar Current/Desired/Applied e ler o diagnóstico resultante. Se a ação oficial continuar a produzir Applied Disabled, o Atlas deve investigar o registo/ack da composição web e `PluginStateStore` que alimentam o worker; não se deve editar o estado persistido à mão nem relaxar `_assert_applied_composition`. Só após Applied Active se deve iniciar o worker e validar adapter injection e ciclo.

DW-07B não concluiu ativação nem operação: zero domínios, monitores, ciclos, resultados, incidentes, outbox ou publicações runtime observados. Não houve tráfego DNS/HTTP externo nesta missão até ao pedido de autenticação. Não foi necessária alteração ao código do Domainer nem nova wheel até este ponto.

## Correção de compatibilidade DW-07B — 14-11-2026

O diagnóstico completo do Plugin Manager autenticado foi `Current=Error`, `Desired=Active`, `Applied=Disabled`, `Diagnostic=initialization_failed`. O journal identifica a causa em `register`: `RuntimeError` de `flask.Blueprint` por não conseguir determinar `root_path` para `domain_watcher.plugin` carregado pelo importer verificado do Atlas. Este é o loader oficial com `importlib.resources` support, conforme os exemplos aprovados do SDK; não é um defeito da composição nem da configuração de ativação.

Corrigido no plugin ao passar `root_path=str(importlib.resources.files(__package__))` explicitamente ao Blueprint, padrão igual ao exemplo oficial `47flare_core2_reference_plugin`. O manifesto, entry point, permissões, Registry e tarefa não mudaram. A versão do package passa a 0.1.2. Wheel construída: `47flare_domain_watcher-0.1.2-py3-none-any.whl`, SHA-256 `b123940224987680dd930acb5c85ae2f32ec69ca6fb787ef873b891358b92c30`.

Verificação local: 49 testes focados passaram; suíte completa passou (1.147 executados, 17 ignorados). A wheel 0.1.2 foi instalada num diretório Python de teste e carregada pelo verified-wheel loader do Core SDK com plugin explicitamente enabled: composição enabled, root de recursos do Blueprint correto, rota `/domain-watcher/` 200 e `/core/health` 200. Esta validação é sintética/local, não representa instalação DEV.

Pendente: publicar branch/wheel pelo processo oficial; atualizar a distribuição aprovada no catálogo DEV; aplicar a composição e confirmar `Current=Desired=Applied=Active`; validar os adapters oficiais e só então iniciar worker. Até essa composição e validação, não foram criados domínio/monitor nem observados ciclos, histórico, storage runtime, Registry ou outbox. O plugin continua não operacional no DEV.

## Validação DW-06 (local)

- Suite completa: `1.147` casos executados, `1.130` aprovados, `17` ignorados e zero falhas (`FLAREBO_LAB=1`). Inclui os testes existentes de Resource Registry, configuração e SDK, mais adapters de storage/contas e registo da tarefa declarativa simulados.
- Não é uma validação em processo do Core DEV nem prova de instalação/reinício do plugin.

## DW-07B — validação no Atlas DEV (14-11-2026)

### Bloqueio resolvido

Plugin Manager autenticado mostrou `Current=Error`, `Desired=Active`, `Applied=Disabled`, `Diagnostic=initialization_failed`. O journal do Core apontou a falha em `register`: Flask não conseguia inferir a raiz de `domain_watcher.plugin` importado pelo verified loader. O SDK mantém o pacote como recurso verificável, pelo que a correção de compatibilidade foi definir `Blueprint(..., root_path=str(importlib.resources.files(__package__)))`, seguindo os exemplos do SDK. A alteração está em `9187ae5`, sem mudanças ao Core.

A wheel 0.1.2 foi instalada pelo processo standalone oficial (offline, sem dependências). SHA-256: `b123940224987680dd930acb5c85ae2f32ec69ca6fb787ef873b891358b92c30`. Foram guardados backups antes da atualização em `/var/backups/47flare-core-standalone/domain-watcher-dw07b-20261114/`; `standalone.sqlite3` e `plugin-state.sqlite` passaram `integrity_check`. O Plugin Manager passou a apresentar `Current=Desired=Applied=Active`, versão 0.1.2. O Core permaneceu `active` após restart.

### Worker e limites

A unidade oficial `47flare-core-plugin-worker.service` ficou ativa, sem `NRestarts`, e foi reiniciada de forma limpa. O journal regista 8 tarefas `plugin_task_finished` entre 21:44:18 e 21:51:21 UTC, com intervalos de 60–61 s e uma conclusão após o restart às 21:50:30. A declaração do manifesto mantém `probe` em 60 s / timeout 30 s. Isto valida scheduler, composição e callback; como ainda não há monitores, não prova requests HTTP.

A página `/domain-watcher/` apresenta uma mensagem de indisponibilidade estática; a implementação devolve sempre `operational: false`. O worker executou com sucesso, portanto a mensagem não reflete o runtime. Corrigir a apresentação no plugin numa alteração posterior.

A criação e o teste real ficaram bloqueados por duas condições concretas:

1. A página Superadmin não expõe formulário de domínio/monitor. Os endpoints do plugin são POST JSON sob CSRF de sessão. Não havia cliente oficial com ação autenticada de escrita disponível; não contornei CSRF nem usei a store diretamente.
2. Os campos oficiais `domain-watcher.control_target_a/b/c` estão vazios. A máquina de estados só permite ONLINE/OFFLINE com maioria de três controlos independentes saudáveis; sem configuração, grava UNKNOWN e não envia tráfego ao domínio monitorizado. Não escolhi serviços de terceiros por iniciativa própria.

Não foram criados domínios, monitores ou resultados; não houve requests DNS/HTTP monitorizados, alterações DNS ou emails. Consequentemente, persistência escrita após restart, Resource Registry para um domínio, incidentes, recuperação, outbox operacional, isolamento entre contas e revogação permanecem por validar no host. O ciclo periódico e composição estão efetivamente integrados, mas o plugin não está operacional para monitorização de websites.

### Verificação de código

49 testes focados aprovados; suite completa aplicável com 1.147 aprovados e 17 ignorados. O harness de wheel instalado localmente verificou verified-wheel composition, root de recursos do Blueprint, rota 200 e Core health 200. A branch `feature/domain-watcher` foi publicada no commit `9187ae5`.

## Snapshot inicial DW-08 — antes da integração (superado pela validação final)

A versão instalada no início desta missão era 0.1.2, ativa segundo a evidência DW-07B. A sessão autenticada do Atlas abriu a página plugin settings e mostrou os três campos A/B/C; o HTML era da versão anterior e não tinha timeout configurável. A página `/domain-watcher/` mostrava zero domínios e zero monitores. Este era o estado antes da integração descrita neste documento.

O código candidato 0.2.0 acrescenta a configuração de timeout ao manifesto, ligação para o ecrã oficial settings, UI e heartbeat. A página de definições genérica é fornecida pelo Core; o plugin não cria uma rota de configuração alternativa. Endpoints de incidentes HTTP 500/timeout/recuperação foram verificados por simuladores em testes, não contra website público. Não foi ainda feito probe HTTP real em DEV e não existem dados que comprovem domínio, monitor, latência, incidente, outbox, persistência pós-restart ou publicação `domain` no Registry nesta revisão.

Testes locais nesta revisão: 45 casos específicos de Domain Watcher (`test_domain_watcher*.py`) e 1.151 casos na suite completa, com 17 ignorados e zero falhas. Essa evidência não substitui instalação/integração no host.

Bloqueios operacionais concretos nessa fotografia inicial: publicar/aplicar a wheel, configurar controlos, obter contexto demo e confirmar execução/persistência. Estes itens foram resolvidos na validação final acima; a entrega real de notificações continua bloqueada pelo dispatcher oficial.

Proposta explícita de health status ao Core: contrato de leitura com `worker_id`, composição aplicada, estado `active/stopped/error`, `last_started_at`, `last_success_at`, `last_error_category`, ciclo atual/duração e `next_run_at`, sem acesso do plugin aos dados privados do worker nem a endpoints administrativos alternativos. É melhoria futura; por agora a UI usa heartbeat salvo pelo callback e mostra o resultado mais recente, marcando o estado parcial quando falta evidência.

## DW-09 — confirmação live e contratos ainda pendentes (15-11-2026)

Uma rota de teste temporária isolada (`domain-watcher-dw09-test.47flare.workers.dev`) permitiu validar HTTP 500 e 404 no monitor periódico e a recuperação após 200. O incidente ficou ativo ao reiniciar o worker oficial e foi recuperado após dois sucessos. A candidata Domain Watcher 0.2.2 acrescenta campos contextuais aos eventos e detalhes do último incidente ao Dashboard/histórico; permanece necessária a atualização pelo catálogo antes desses campos serem observáveis na UI DEV.

O dispatcher durável do Core continua por disponibilizar: a presença de um outbox local/SDK e a aceitação de `events.emit` não são prova de envio ao utilizador. Sem ack/retry/deduplicação contratados e sem destinatários/preferências resolvidos no Core, o plugin não envia emails nem declara entrega. O ciclo live `06:43:11` confirmou `UNKNOWN` com um de três controlos saudável e nenhum novo incidente; os controlos foram repostos e dois 200 restauraram ONLINE.

### Evidência para integração Core — execução acima do timeout

Com o monitor sintético apontado para o endpoint `/timeout` (handler espera 15 s; timeout configurado do monitor 10 s), o histórico e heartbeat públicos do plugin ficaram sem linha nova desde `06:47:18`. O journal público da unidade oficial apenas registou `plugin_task_finished` em `06:48:53`; não há `ProbeResult` de timeout recuperável no endpoint oficial. Após mudar o monitor para `/status/200` e reiniciar apenas `47flare-core-plugin-worker.service`, o callback atualizou heartbeat e gravou 200/ONLINE em `06:51:01`; unidade `active`, `NRestarts=0`. A implementação local captura `TimeoutError` e tem teste determinístico, portanto a evidência aponta para timeout/encerramento do runner ou da camada de transporte/worker, mas não permite atribuir sem logs identificados por plugin/task. Pedido ao Core: incluir `plugin_id`, `task_id`, `started_at`, duração, estado (`success/timeout/error/cancelled`) e categoria de erro no registo de tarefa; confirmar se `timeout_seconds=30` inclui as verificações de controlo e probes seriais; garantir que o callback não fica órfão e que timeout é persistido como resultado ou erro observável. Não aumentar silenciosamente o timeout nem alterar a unidade pelo plugin.

O teste por cliente e a revogação live requerem principals sintéticos não-superadmin disponibilizados pelo fluxo oficial. Não se usaram cookies, tokens ou tabelas privadas para simular um cliente; a autorização e isolamento continuam cobertos nos testes do plugin. A versão ativa 0.2.1 não expõe incidente/outbox no histórico para obter IDs/eventos live; a candidata 0.2.2 acrescenta esse read model, mas a atualização oficial da distribuição ainda está por aplicar.
