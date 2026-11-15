# Proposta de integração — Domain Watcher

## Estado dos contratos Atlas DEV

Referência observada depois do restart: Core e worker apontam para `/opt/47flare-core-standalone/releases/atlas-plugin-infrastructure-1fd3e57/app`; Core API 1.1.0. Estão disponíveis storage com migrations, contexto/diretório de contas, `context.resources` e scheduler declarativo. A branch `feature/atlas-resource-registry` (`b4f8953`) não é a tree executada. O commit Git completo da release precisa de confirmação pela integração. Esta branch não altera o Core.

## Pedidos concretos ao responsável Core/integração

1. **Concluído — armazenamento:** manter o handle `core.plugin_storage` scoped por plugin (`connect`, `transaction`, `migrate`); adapter aplicado em `initialize`. A tarefa corre no processo worker oficial e recebe a composição/plugin ports do host. Confirmar a política de backup, retenção, restore e rollback de migration.
2. **Concluído — contas:** o plugin usa `core.account_context` para contexto autorizado e `core.account_directory.list_active()` para listagem; verificar a composição no Manager após instalação. Não criar diretório paralelo.
3. **Concluído — Resource Registry:** `context.resources.resolve_service_id` resolve o serviço provider; manter configuração host allowlisted para tipos `domain`/`hosting` e relação `domain-watcher.domain.hosted_on`. O plugin não publica recursos Servers.
4. **Instalado, por validar — execução periódica:** o Core DEV expõe `periodic_tasks` e `context.register_periodic_task`; o worker systemd está ativo. Wheel 0.1.1 descoberta, mas plugin desativado. Após autorização, validar registo, claim, timeout, persistência após restart e shutdown limpo em runtime. Confirmar com a equipa o commit Git completo que corresponde ao sufixo de release `1fd3e57`.
5. **Obrigatório — eventos/notificações:** publisher/outbox tipado do Core existe, mas falta dispatcher/consumer e resolução autorizada de destinatários. Fornecer ack, retry/backoff, idempotency key, dead-letter/alerta e destinatários autorizados. Deve respeitar preferências individuais e de conta, domínio/monitor associado, revogação e `notifications_suppressed` durante manutenção. Não criar um SMTP paralelo.
6. **Instalado — ativação DEV pendente:** wheel aprovada por hash e catálogo host-owned com scopes mínimos; plugin permanece desativado. Após confirmação de ativação, validar navegação/grants e iniciar com um único monitor de demonstração controlado, sem monitorizar automaticamente o inventário.

## Fronteiras

- `core.plugin_storage` é a única fonte de verdade quando injetado. A SQLite dedicada permanece apenas adapter de compatibilidade explícita DEV; não se compõem simultaneamente.
- Resource Registry armazena referências compartilhadas de domínios/alojamentos, nunca histórico, incidentes, outbox ou estado operacional.
- Domainer associa domínio verificado a recurso `hosting` existente via Registry; Servers mantém propriedade do recurso hosting.
- `events` no manifesto é declarativo e a publicação oficial fica na outbox. Sem dispatcher não existe entrega de email ou notificação operacional; callback periódico não pode publicar eventos que exijam sessão de utilizador.
- Não alterar o Core, dependências do Core ou os dados privados de outros plugins para fechar esses contratos.

## Testes para integração

Antes de declarar operação: instalar e compor wheel pelo Plugin Manager; validar navegação/permissões/CSRF e isolamento; provar persistência e incidentes após reinício; executar ciclos reais a 60 segundos sob supervisor; exercitar outbox/dispatcher com confirmação idempotente e política de preferências/manutenção; manter só um monitor demo. Nenhum destes critérios pode ser inferido apenas dos testes unitários/adapters simulados.

## Atualização DW-08 — contratos e integração

O candidato `0.2.0` continua a usar as APIs genéricas documentadas: plugin configuration view para URLs de controlo e timeout, `core.plugin_storage`, Account Context/Directory, `context.resources` e tarefa SDK. Nenhuma alteração específica ao Core é requerida para implementar os formulários ou o motor de monitorização.

### Pedido obrigatório ao Core

- Dispatcher oficial do outbox com ack/retry/backoff, idempotency/deduplicação durável, dead-letter/alerta, resolução autorizada de destinatários, enforcement de preferências e supressão de manutenção, e health/lag observável. Até estar disponível, eventos ficam persistidos para entrega futura; não há email.
- Conta ou contexto demo com serviço `domain-watcher.domains` provisionado pelo host se for necessário publicar `example.com` no Registry sem associar o domínio a cliente. O plugin não pode fabricar serviço/conta, nem registar recurso sem provider autorizado.

### Melhoria futura

- Uma API host-only read-only de health do scheduler (estado da composição, worker, callback recente, último erro e próximo ciclo) para distinguir `scheduler active` de “callback teve sucesso recentemente”. O candidato apresenta o segundo como proxy explícito.

### Verificação pendente

A wheel candidata, formulário novo, controlos públicos, monitor de demonstração, resultados HTTP reais, histórico após restart e recurso Registry devem ser validados em DEV após instalação pelo catálogo/Plugin Manager. A UI atual observada ainda é da 0.1.2. Não alterar Core, catálogo de outros plugins ou dados de cliente para acelerar este percurso.
