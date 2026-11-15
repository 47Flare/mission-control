# Proposta de integração — Domain Watcher

## Estado dos contratos Atlas DEV

Referência observada em DW-08: Core e worker usam a release `atlas-plugin-worker-composition-c5f0bfc`; Core API 1.1.0. Estão disponíveis storage com migrations, contexto/diretório de contas, `context.resources` e scheduler declarativo. A branch `feature/atlas-resource-registry` (`b4f8953`) não é a tree executada. Esta branch não altera o Core.

## Pedidos concretos ao responsável Core/integração

1. **Concluído — armazenamento:** manter o handle `core.plugin_storage` scoped por plugin (`connect`, `transaction`, `migrate`); adapter aplicado em `initialize`. A tarefa corre no processo worker oficial e recebe a composição/plugin ports do host. Confirmar a política de backup, retenção, restore e rollback de migration.
2. **Concluído e validado em DEV — contas:** o plugin usa `core.account_context` para contexto autorizado e `core.account_directory.list_active()` para listagem. A conta sintética `Atlas Admin Audit Account 20261113` foi associada pela UI oficial; não foi usada conta de cliente. Não criar diretório paralelo.
3. **Concluído — Resource Registry:** `context.resources.resolve_service_id` resolve o serviço provider; manter configuração host allowlisted para tipos `domain`/`hosting` e relação `domain-watcher.domain.hosted_on`. O plugin não publica recursos Servers.
4. **Concluído em runtime — execução periódica:** o Core DEV expõe `periodic_tasks` e `context.register_periodic_task`; o worker systemd está ativo. A wheel 0.2.1 foi composta; os ciclos reais executaram em intervalos de cerca de 61 s e voltaram depois de restart do worker. O estado de execução no Dashboard usa heartbeat do próprio callback, pois não existe health nativo do scheduler.
5. **Obrigatório — eventos/notificações:** publisher/outbox tipado do Core existe, mas falta dispatcher/consumer e resolução autorizada de destinatários. Fornecer ack, retry/backoff, idempotency key, dead-letter/alerta e destinatários autorizados. Deve respeitar preferências individuais e de conta, domínio/monitor associado, revogação e `notifications_suppressed` durante manutenção. Não criar um SMTP paralelo.
6. **Concluído em DEV:** Plugin Manager confirma Current=Desired=Applied=Active em 0.2.1; permissões e navegação estão disponíveis. Um único monitor `https://example.com/` foi criado manualmente e não foi ativada monitorização automática de inventário.

## Fronteiras

- `core.plugin_storage` é a única fonte de verdade quando injetado. A SQLite dedicada permanece apenas adapter de compatibilidade explícita DEV; não se compõem simultaneamente.
- Resource Registry armazena referências compartilhadas de domínios/alojamentos, nunca histórico, incidentes, outbox ou estado operacional.
- Domainer associa domínio verificado a recurso `hosting` existente via Registry; Servers mantém propriedade do recurso hosting.
- `events` no manifesto é declarativo e a publicação oficial fica na outbox. Sem dispatcher não existe entrega de email ou notificação operacional; callback periódico não pode publicar eventos que exijam sessão de utilizador.
- Não alterar o Core, dependências do Core ou os dados privados de outros plugins para fechar esses contratos.

## Critérios de validação

Para a monitorização periódica, validar composição e permissões pelo Plugin Manager, isolamento, storage durável, Resource Registry, probes HTTP reais a 60 s sob supervisor e persistência após restart do worker. DW-08 confirmou esses critérios com um único monitor demo.

Para declarar a entrega de notificações operacional, falta integrar e validar dispatcher, ack/retry, deduplicação, destinatários autorizados, preferências e supressão por manutenção. Isso não bloqueia o motor de monitorização e não foi declarado operacional nesta missão. Cenários de incidentes foram simulados nos testes; não foi usado website de terceiros para provocar uma falha real.

## Atualização DW-08 — contratos e integração

O Domain Watcher `0.2.1` usa as APIs genéricas documentadas: plugin configuration view para URLs de controlo e timeout, `core.plugin_storage`, Account Context/Directory, `context.resources` e tarefa SDK. Nenhuma alteração específica ao Core foi requerida para integrar a interface ou motor de monitorização.

### Pedido obrigatório ao Core

- Dispatcher oficial do outbox com ack/retry/backoff, idempotency/deduplicação durável, dead-letter/alerta, resolução autorizada de destinatários, enforcement de preferências e supressão de manutenção, e health/lag observável. Até estar disponível, eventos ficam persistidos para entrega futura; não há email.
- Nenhum pedido adicional para conta demo: o catálogo e a associação oficial `domain-watcher.domains` à conta sintética de auditoria foram configurados na UI Core. O plugin não fabricou serviço/conta nem registou o recurso sem provider autorizado.

### Melhoria futura

- Uma API host-only read-only de health do scheduler (estado da composição, worker, callback recente, último erro e próximo ciclo) para distinguir `scheduler active` de “callback teve sucesso recentemente”. O candidato apresenta o segundo como proxy explícito.

### Verificação DW-08

Validação concluída para monitorização periódica: `example.com` associado à conta sintética, Registry publicado, dez resultados HTTP 200/ONLINE em 90–110 ms, persistidos antes e após restart do worker; core e worker permaneceram ativos e o Plugin Manager reportou 0.2.1 Active. Testes simulados cobrem HTTP 500, timeout, incidente após duas falhas, recuperação após dois sucessos, idempotência e `UNKNOWN`. Não houve endpoint público de falha controlado, por isso essas falhas não foram provocadas no Atlas. Não foram enviados emails. O dispatcher oficial, destinatários e entrega continuam pendentes; nenhuma alteração ao Core ou a dados de cliente ocorreu.

## DW-09 — observação operacional em 15-11-2026

## DW-09B — integração com SDK atual e limite do worker

A revisão SDK/DEV consultada para esta candidata confirma Core API 1.1.0, Plugin Contract 1.0.0, scheduler do worker e `context.events`/`core.events` do dispatcher v1. Manifesto 0.2.3 declara `incident.opened`, `incident.recovered`, `monitor.unknown` e `monitor.restored`, com canais `in_app`, permissão `domain-watcher:view`, `service_key=domain-watcher.domains` e chave idempotente por transição. A compatibilidade passou nos testes do SDK e no parser do manifesto da wheel isolada. O runtime ainda tem 0.2.1; não se afirma aceitação live dos eventos.

O diagnóstico do timeout mostra que há um limite rígido de callback de 30 s no runner. A correção do plugin partilha deadline em DNS/HTTP, limita o tempo através dos IPs e executa os três controlos em paralelo. Não se pede API privada nem alteração do Core. Como melhoria operacional, o health/log do scheduler deve expor outcome e duração da task (incluindo timeout/cancelled), para diferenciar falha do website de kill do processo executor.

O endpoint controlado respondeu com 200, 404, 500 e 503 por rotas independentes; a rota de timeout esperou 15 s e o `curl --max-time 3` no container DEV terminou com timeout local (HTTP 000). O monitor real persistiu 500 em 06:12:12 e seguintes, mantendo um único incidente; após restart da unidade de worker às 06:15:10, o incidente continuou e foi recuperado com 200 em 06:16:17/06:17:18. Duas respostas 404 em 06:25:27/06:26:28 levaram a OFFLINE; os 200 em 06:27:29–06:29:31 recuperaram. A rota timeout ainda não apareceu de forma verificável no histórico devolvido pela versão 0.2.1 e fica por confirmar no host.

A versão 0.2.2 candidata acrescenta metadados de conta, domínio, recurso, instante/severidade e duração aos eventos, resumo do incidente na página e dados do incidente/outbox pendente ao endpoint de histórico. Foram acrescentados testes de transição e reabertura da store. É necessária publicação/aplicação oficial da wheel para observar a interface melhorada no DEV.

### Achado de execução do worker

Com o endpoint de teste de 15 s e timeout do monitor de 10 s, a evidência disponível não mostra uma linha de resultado `timeout`: heartbeat/histórico ficaram em `06:47:18` enquanto o journal da unidade oficial registou `plugin_task_finished` às `06:48:53`. Depois da alteração do monitor para 200 e restart apenas da unidade oficial, o heartbeat e o resultado 200 reapareceram às `06:51:01`. Isto não basta para atribuir a causa ao Core, mas requer diagnóstico host-side porque a versão de código captura `TimeoutError` e os testes determinísticos passam. Proposta concreta: o logger/health oficial de tasks deve expor `plugin_id`, `task_id`, instante de início, duração e outcome com `timeout/error/cancelled`; documentar o significado de `timeout_seconds` e assegurar que timeout de callback não omite silenciosamente resultado/erro nem impede as execuções seguintes.

### Confirmado live em DW-09

Os probes reais contra endpoint controlado produziram 500, 404 e 503; o 500 e 404 levaram a incidentes após falhas consecutivas e foram recuperados por dois 200. Um período de quorum 1/3 de controlos gerou `UNKNOWN` para ambos os monitores, sem criar incidente falso; depois da reposição dos controlos, o plugin exigiu dois sucessos antes de ONLINE. O histórico ativo 0.2.1 não devolve incident IDs/outbox, pelo que não se pode afirmar a inspeção live dos IDs/eventos sem a versão 0.2.2 e sem endpoint oficial de consulta do Core event publisher. Nenhum email foi enviado.

Sem dispatcher oficial verificável, os eventos não representam notificação entregue; não houve email. A confirmação live de UNKNOWN sob maioria de observabilidade insuficiente e de isolamento com principal de cliente ficam pendentes, apesar da cobertura automatizada. Ver `domain-watcher-dw09-operational-validation.md` para evidência e limites.
