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

Validação concluída para monitorização periódica: `example.com` associado à conta sintética, Registry publicado, três resultados HTTP 200/ONLINE em 101/96/105 ms, persistidos antes e após restart do worker; core e worker permaneceram ativos e o Plugin Manager reportou 0.2.1 Active. Testes fakes cobrem HTTP 500, timeout, incidente após duas falhas, recuperação após dois sucessos, idempotência e `UNKNOWN`. Não houve endpoint público de falha controlado, por isso essas falhas não foram provocadas no Atlas. Não foram enviados emails. O dispatcher oficial, destinatários e entrega continuam pendentes; nenhuma alteração ao Core ou a dados de cliente ocorreu.
