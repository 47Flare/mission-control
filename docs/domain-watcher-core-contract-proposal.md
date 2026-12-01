# Proposta de integração — Domain Watcher

## CONSOLIDATION 06 — pedidos concretos ao owner Atlas

O plugin implementa adapter local para consumo de snapshot e importação em `plugin_storage`; a integração permanece gated até o owner Core/host rever/publicar `core.domain_migration` V2 e adicionar a porta à allowlist de forma host-owned. Pedido ao owner:

1. Fornecer o port apenas ao `domain-watcher` ativo, com operações snapshot read-only, ACK freeze/unfreeze, relatório de parity e leitura do snapshot; validar `operation_id`, ator Superadmin e lifecycle da mesma distribuição em cada chamada.
2. Executar o callback verificador da distribuição assinada/ativa depois da leitura da persistência; comparar `snapshot_id`, `plan_digest`, `snapshot_sha256`, event watermark e Registry audit watermark com o registo host-owned antes de aceitar parity.
3. Definir o mecanismo auditado de revisão/resolução de crosswalk e findings manuais, e aprovar cutover/retirement separadamente. Até lá, o plugin rejeita qualquer plano com revisão manual e não expõe ação de cutover.
4. Publicar uma porta de leitura de Domain Ownership que injete contexto autenticado e autorizado (conta, caller plugin, serviço, permissões e lifecycle); `HostAuthorizedDomainContext` é implementação interna candidata, não API pública.

O plugin não precisa de uma nova base de dados nem de ler tabelas internas do Core. A paridade dos registos importados é comprovada por readback do `plugin_storage`; a decisão global de cutover é responsabilidade do host.

## MC-DOMAIN-LOGS-01 — adoção do contrato MC-LOGS-02 (28-11-2026)

O requisito de auditoria deste plugin já tem contrato oficial: Core API `context.services.audit.emit(event, fields)` para registos duráveis e `emit_log(event, fields)` para telemetria técnica best-effort, conforme `PLUGIN_AUDIT_LOG_CONTRACT_V1.md` publicado com `atlas-mc-logs-02-a4c7ea7`. Não se solicita API, esquema, tabela ou extensão nova ao Core.

A candidata 0.2.6 traduz incidentes, alterações administrativas e recusas explícitas em `emit`; probes falhados, transições de estado e falhas operacionais/de entrega em `emit_log`. O Core atribui o plugin de origem, ator, conta autenticada e correlation ID. Metadados são tipados e allowlisted; referências a objetos são hashes curtos. A emissão de Logs é separada da publicação dos eventos de notificação N01, que continua idempotente e preserva a sua outbox. Nenhuma mensagem de email é criada pelo plugin.

Limite de entrega: o sink `emit` não declara chave de idempotência nem transação partilhada com a store do plugin. Assim, a candidata evita duplicação no ciclo normal ao auditar apenas transições já persistidas, mas não afirma exactly-once perante queda do processo entre o commit do estado e a escrita do Core. Não se cria uma outbox de auditoria paralela; se o Core vier a oferecer emissão idempotente/transactional, pode ser adotada como melhoria futura sem alterar a semântica atual.

Estado validado: 59 testes focados em mocks confirmam formato, transições, ausência de log em HTTP 200, `UNKNOWN` sem falso incidente, preservação e retry das notificações N01 e fallback de falha do sink. A suite completa passou com 1.166 testes/17 ignorados antes do teste adicional de retry, executado também com sucesso no conjunto focado. A branch candidata 0.2.6 está publicada, mas a instalação não avançou: o helper MC-DEVOPS-01 falha ao executar `pip wheel` na raiz da árvore Git e não aceita subdiretório de pacote. A consulta da Central Logs com evento live exige que o responsável atualize o helper host-owned e que a wheel seja instalada oficialmente; não é alegada como concluída nesta missão.

## Estado dos contratos Atlas DEV

Referência observada em DW-08: Core e worker usam a release `atlas-plugin-worker-composition-c5f0bfc`; Core API 1.1.0. Estão disponíveis storage com migrations, contexto/diretório de contas, `context.resources` e scheduler declarativo. A branch `feature/atlas-resource-registry` (`b4f8953`) não é a tree executada. Esta branch não altera o Core.

## Pedidos concretos ao responsável Core/integração

1. **Concluído — armazenamento:** manter o handle `core.plugin_storage` scoped por plugin (`connect`, `transaction`, `migrate`); adapter aplicado em `initialize`. A tarefa corre no processo worker oficial e recebe a composição/plugin ports do host. Confirmar a política de backup, retenção, restore e rollback de migration.
2. **Concluído e validado em DEV — contas:** o plugin usa `core.account_context` para contexto autorizado e `core.account_directory.list_active()` para listagem. A conta sintética `Atlas Admin Audit Account 20261113` foi associada pela UI oficial; não foi usada conta de cliente. Não criar diretório paralelo.
3. **Concluído — Resource Registry:** `context.resources.resolve_service_id` resolve o serviço provider; manter configuração host allowlisted para tipos `domain`/`hosting` e relação `domain-watcher.domain.hosted_on`. O plugin não publica recursos Servers.
4. **Concluído em runtime — execução periódica:** o Core DEV expõe `periodic_tasks` e `context.register_periodic_task`; o worker systemd está ativo. A wheel 0.2.1 foi composta; os ciclos reais executaram em intervalos de cerca de 61 s e voltaram depois de restart do worker. O estado de execução no Dashboard usa heartbeat do próprio callback, pois não existe health nativo do scheduler.
5. **Concluído no Core, integração bloqueada pela composição:** o dispatcher/outbox N01 está publicado e funcional. A entrada aprovada do Domain Watcher no catálogo não expõe `core.events` ao worker. Requer allowlist pelo fluxo oficial de capabilities; não alterar o Core nem editar manualmente o catálogo.
6. **Concluído em DEV:** Plugin Manager confirma Current=Desired=Applied=Active em 0.2.1; permissões e navegação estão disponíveis. Um único monitor `https://example.com/` foi criado manualmente e não foi ativada monitorização automática de inventário.

## Fronteiras

- `core.plugin_storage` é a única fonte de verdade quando injetado. A SQLite dedicada permanece apenas adapter de compatibilidade explícita DEV; não se compõem simultaneamente.
- Resource Registry armazena referências compartilhadas de domínios/alojamentos, nunca histórico, incidentes, outbox ou estado operacional.
- Domainer associa domínio verificado a recurso `hosting` existente via Registry; Servers mantém propriedade do recurso hosting.
- `events` e `notification_events` no manifesto são declarativos. O publisher oficial só aceita eventos com `account_id`/`service_id` válidos via worker autorizado. Nesta composição `context.events` não está presente, pelo que os eventos ficam na outbox local; não são eventos aceites pelo N01.
- Não alterar o Core, dependências do Core ou os dados privados de outros plugins para fechar esses contratos.

## Critérios de validação

Para a monitorização periódica, validar composição e permissões pelo Plugin Manager, isolamento, storage durável, Resource Registry, probes HTTP reais a 60 s sob supervisor e persistência após restart do worker. DW-08 confirmou esses critérios com um único monitor demo.

Para declarar a entrega de notificações operacional, falta disponibilizar `core.events` no allowlist aprovado para o worker e validar aceitação/ack, deduplicação e destinatários autorizados através da UI/API oficial N01. O dispatcher N01 existe; não falta construir outro. Isto não bloqueia o motor de monitorização.

## Atualização DW-08 — contratos e integração

O Domain Watcher usa as APIs genéricas documentadas: plugin configuration view, `core.plugin_storage`, Account Context/Directory, `context.resources` e tarefa SDK. A release N01 acrescentou o publisher oficial `context.events`, mas a capability não está allowlisted na composição atual do worker.

### Pedido obrigatório ao Core

- O dispatcher/outbox oficial já está publicado em N01. O pedido obrigatório em aberto é a exposição da capability oficial `core.events` na composição/catalog entry aprovada do Domain Watcher, para worker/web conforme o modelo de confiança, seguida de aplicação pelo Plugin Manager. Eventos permanecem pendentes localmente enquanto o publisher não estiver acessível.
- Nenhum pedido adicional para conta demo: o catálogo e a associação oficial `domain-watcher.domains` à conta sintética de auditoria foram configurados na UI Core. O plugin não fabricou serviço/conta nem registou o recurso sem provider autorizado.

### Melhoria futura

- Uma API host-only read-only de health do scheduler (estado da composição, worker, callback recente, último erro e próximo ciclo) para distinguir `scheduler active` de “callback teve sucesso recentemente”. O candidato apresenta o segundo como proxy explícito.

### Verificação DW-08

Validação concluída para monitorização periódica: `example.com` associado à conta sintética, Registry publicado, dez resultados HTTP 200/ONLINE em 90–110 ms, persistidos antes e após restart do worker; core e worker permaneceram ativos e o Plugin Manager reportou 0.2.1 Active. Testes simulados cobrem HTTP 500, timeout, incidente após duas falhas, recuperação após dois sucessos, idempotência e `UNKNOWN`. Não houve endpoint público de falha controlado, por isso essas falhas não foram provocadas no Atlas. Não foram enviados emails. O dispatcher oficial, destinatários e entrega continuam pendentes; nenhuma alteração ao Core ou a dados de cliente ocorreu.

## DW-09 — observação operacional em 15-11-2026

## DW-09B — integração com SDK atual e limite do worker

A revisão SDK/DEV confirma Core API 1.1.0, Plugin Contract 1.0.0, scheduler do worker e publisher `context.events` do dispatcher v1. O manifesto 0.2.4 declara os quatro eventos com canal `in_app`, permissão `domain-watcher:view` e `service_key=domain-watcher.domains`. A wheel passou testes SDK e foi instalada em DEV; no runtime a capability não está exposta ao worker, pelo que não há aceitação live dos eventos.

O diagnóstico do timeout mostra que há um limite rígido de callback de 30 s no runner. A correção do plugin partilha deadline em DNS/HTTP, limita o tempo através dos IPs e executa os três controlos em paralelo. Não se pede API privada nem alteração do Core. Como melhoria operacional, o health/log do scheduler deve expor outcome e duração da task (incluindo timeout/cancelled), para diferenciar falha do website de kill do processo executor.

## DW-10 — integração N01

Contrato confirmado na release `atlas-notification-dispatcher-00eeb25` (`00eeb258`, branch `feature/atlas-notification-dispatcher`, Core API 1.1.0): declarar IDs tanto em `events` como em `notification_events`; cada policy requer `event`, `permission`, `service_key`, `severity`, títulos PT/EN, `body_fields`, `channels`, `suppression_field` e `resource_field`. O canal `in_app` é o único habilitado na candidata 0.2.4.

O plugin publica exclusivamente por `context.events.emit(event_type,payload,idempotency_key)`. Em tarefa periódica, o payload inclui `account_id` e `service_id`; o primeiro vem do domínio persistido, o segundo do estado do recurso registado através de `context.resources`. O Core confirma conta ativa, associação do serviço ao plugin/conta e permissão antes de aceitar. IDs de domínio, monitor, recurso e incidente são incluídos conforme aplicável. Nunca aceitar destinatários ou service IDs do pedido do utilizador.

Chaves idempotentes: `<incident_id>:opened` e `<incident_id>:recovered`; a outbox própria retém falhas até aceitação, e o publisher Core deduplica por plugin/conta/chave. Após aceitação, o dispatcher faz entrega idempotente por `event_id`/destinatário. O Core seleciona destinatários ativos, revalida grants/membership/serviço e aplica preferências individuais e silenciamentos administrativos. O plugin sinaliza manutenção e mute administrativo local pelo campo declarado `notifications_suppressed`. Eventos `UNKNOWN` descrevem perda de observabilidade, nunca indisponibilidade do website. Não se implementa canal SMTP; email está fora da policy.

Preferências individuais passam pelo painel oficial `/dashboard/notifications/preferences`; o formulário de domínio liga a esse painel e o handler do plugin recusa escritas individuais. O silenciamento local de monitor permanece exclusivo do Superadmin; se o seu estado não puder ser lido, o plugin suprime a notificação e continua a monitorizar. O dispatcher também aplica os seus próprios mutes administrativos, inclusive entre aceitação e entrega.

A candidata declara também `monitor.unknown` e `monitor.restored`. O estado `UNKNOWN` não abre incidente de website. A wheel 0.2.4 foi instalada pelo fluxo oficial. Na prova live, `incident.opened` e `incident.recovered` foram persistidos na outbox local, sem registo na vista N01 de eventos recebidos; o dispatcher não aceitou os eventos.

### Verificação DW-10

- Suite completa do repositório/plugin após as alterações: **1.162 testes, 17 ignorados, zero falhas**. Suite focada do Domainer: 58 passaram. Suite oficial Core para eventos, manifesto/registry, scheduler, notificações e rotas: 42 passaram.
- Harness isolado com `SQLitePluginEventOutbox` e `PluginEventView` oficiais do commit N01 validou manifesto 0.2.4, publicação de abertura e recuperação, deduplicação da abertura repetida e rejeição de conta/serviço inválidos; duas linhas ficaram pendentes no outbox Core. Não foi consultada a base live.
- Wheel final `47flare_domain_watcher-0.2.4-py3-none-any.whl`, SHA-256 `9818b3bcb451aa4e6c406958dee618dff6385f02144edafbb69c2097b47f3d40`; `pip check` limpo, parser do SDK aceitou quatro policies e harness N01 passou com a wheel instalada.
- DEV apresenta 0.2.4 Active; worker e scheduler ativos. O ciclo live 17:00:51–17:02:54 UTC realizou dois timeouts (~10,0 s), abriu o incidente `8de82d4dc13e4f398e456717b3398797`, e dois HTTP 200 (~308/299 ms) recuperaram-no. A outbox do plugin mostra uma entrada `incident.opened` e uma `incident.recovered` para esse incidente, juntamente com eventos antigos não enviados. A UI N01 continua “Sem eventos” e “Sem entregas”; email permanece desativado (`0`). Isto demonstra produção/retenção local, não aceitação/entrega N01.
- A entrada aprovada do catálogo não inclui `core.events`; por isso o plugin não recebe `context.events` no worker. Proposta ao agente Core/integração: adicionar `core.events` à allowlist oficialmente aprovada de `domain-watcher`, reaplicar pelo Plugin Manager e confirmar a aceitação idempotente e as duas entregas `in_app`. Não alterar diretamente catálogo/Core nem reenviar por transporte próprio.
- A validação automática cobre deduplicação e falha/retry, mas a sequência live não validou deduplicação no N01 porque os eventos não foram aceites. As chaves `<incident_id>:opened`/`:recovered` continuam pendentes na outbox do plugin para reprocessamento depois de autorizada a capability. Não foram enviados emails.

O endpoint controlado respondeu com 200, 404, 500 e 503 por rotas independentes; a rota de timeout esperou 15 s e o `curl --max-time 3` no container DEV terminou com timeout local (HTTP 000). O monitor real persistiu 500 em 06:12:12 e seguintes, mantendo um único incidente; após restart da unidade de worker às 06:15:10, o incidente continuou e foi recuperado com 200 em 06:16:17/06:17:18. Duas respostas 404 em 06:25:27/06:26:28 levaram a OFFLINE; os 200 em 06:27:29–06:29:31 recuperaram. A rota timeout ainda não apareceu de forma verificável no histórico devolvido pela versão 0.2.1 e fica por confirmar no host.

A versão 0.2.2 candidata acrescenta metadados de conta, domínio, recurso, instante/severidade e duração aos eventos, resumo do incidente na página e dados do incidente/outbox pendente ao endpoint de histórico. Foram acrescentados testes de transição e reabertura da store. É necessária publicação/aplicação oficial da wheel para observar a interface melhorada no DEV.

### Achado de execução do worker

Com o endpoint de teste de 15 s e timeout do monitor de 10 s, a evidência disponível não mostra uma linha de resultado `timeout`: heartbeat/histórico ficaram em `06:47:18` enquanto o journal da unidade oficial registou `plugin_task_finished` às `06:48:53`. Depois da alteração do monitor para 200 e restart apenas da unidade oficial, o heartbeat e o resultado 200 reapareceram às `06:51:01`. Isto não basta para atribuir a causa ao Core, mas requer diagnóstico host-side porque a versão de código captura `TimeoutError` e os testes determinísticos passam. Proposta concreta: o logger/health oficial de tasks deve expor `plugin_id`, `task_id`, instante de início, duração e outcome com `timeout/error/cancelled`; documentar o significado de `timeout_seconds` e assegurar que timeout de callback não omite silenciosamente resultado/erro nem impede as execuções seguintes.

### Confirmado live em DW-09

Os probes reais contra endpoint controlado produziram 500, 404 e 503; o 500 e 404 levaram a incidentes após falhas consecutivas e foram recuperados por dois 200. Um período de quorum 1/3 de controlos gerou `UNKNOWN` para ambos os monitores, sem criar incidente falso; depois da reposição dos controlos, o plugin exigiu dois sucessos antes de ONLINE. O histórico ativo 0.2.1 não devolve incident IDs/outbox, pelo que não se pode afirmar a inspeção live dos IDs/eventos sem a versão 0.2.2 e sem endpoint oficial de consulta do Core event publisher. Nenhum email foi enviado.

Sem dispatcher oficial verificável, os eventos não representam notificação entregue; não houve email. A confirmação live de UNKNOWN sob maioria de observabilidade insuficiente e de isolamento com principal de cliente ficam pendentes, apesar da cobertura automatizada. Ver `domain-watcher-dw09-operational-validation.md` para evidência e limites.
