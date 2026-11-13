# Proposta para Core/integração — contratos mínimos Domain Watcher

Esta proposta acompanha a branch `feature/domain-watcher`. Não altera o Core nem cria um caminho de produção alternativo. O plugin usa apenas o mecanismo público SDK v1 `CoreServices.plugin_ports`, lifecycle `create_plugin/register/initialize/shutdown`, políticas de rota e menu PT/EN.

## 1. Store plugin-owned

Propor ao agente de integração uma porta host-owned versionada, entregue em `plugin_ports["domain-watcher"]["repository"]`. O contrato funcional que o plugin precisa já está em `domain_watcher/contracts.py:DomainRepository`.

Requisitos do adapter:

- namespace isolado `domain-watcher`, sem tabelas de identidade/Core;
- transações serializáveis ou compare-and-set por `monitor_id` para impedir dois workers de abrir/recuperar o mesmo incidente;
- operações account-scoped e paginação limitada;
- gravação atómica de transição de incidente com evento/outbox idempotente;
- TTL de desafio DNS e retenção por categoria (resultados 30 dias, agregados 12 meses, incidentes 24 meses), sem eliminar incidentes ativos/auditoria;
- migração versionada, backup/restore e sinal explícito de disponibilidade.

Não há persistência funcional plugável no SDK atual. A implementação e testes usam a interface; nenhuma store em memória é selecionada automaticamente pelo plugin.

## 2. Worker/scheduler

Propor uma porta supervisionada `register_periodic(job_name, interval_seconds, callback)` em `plugin_ports["domain-watcher"]["scheduler"]`, com worker fora dos handlers web, lease/lock por job, timeout/cancelamento, retry limitado, heartbeat e shutdown. A callback é `MonitorEngine.run_once`; o motor não cria threads, timers ou loops.

O host deverá configurar intervalos e concorrência. O plugin precisa de um lock/lease por ronda e locking/CAS na store para concorrência entre processos. Até existir o adapter, a rota `admin/monitor/run-once` serve apenas diagnóstico/teste autorizado e não constitui agendamento operacional.

## 3. Eventos/notificações

Propor `events.emit(event_type, payload, idempotency_key)` com persistência durável (outbox), retry e entrega desacoplados. Eventos estruturados desta candidata:

- `domain_watcher.incident.opened`
- `domain_watcher.incident.recovered`
- `domain_watcher.monitor.unknown`
- `domain_watcher.monitor.restored`

Payload deve identificar monitor, incidente e instante; nunca incluir token TXT. Evento de incidente inclui `notifications_suppressed` para política de manutenção. O host aplica resolução de destinatários por conta e permissões, preferências administrativas/individuais, canal email e futuramente push, sem duplicados por `idempotency_key`. Falha de entrega não pode reverter a transição.

O SDK atual não oferece serviço oficial uniforme de eventos/entrega. O sink de teste não é apresentado como serviço Atlas.

## Portas adicionais

A composição confiável precisa ainda fornecer `dns` (TXT e A/AAAA), `transport` (HTTP pinned ao IP resolvido, SNI e TLS verificado), `observability` (pelo menos três controlos independentes), `clock` e `account_directory.exists(account_id)`. Estas são portas de feature concedidas pelo host através do mecanismo SDK existente, não imports ou tabelas privadas. A rede externa real não será acionada em testes.

## Pedidos concretos ao agente responsável

1. Rever/adotar os contratos acima como `domain-watcher` host bundle v1 e disponibilizar interfaces de conformidade no SDK.
2. Implementar store plugin-owned com transações/CAS e outbox na camada aprovada de integração, fora do plugin e sem acesso à SQLite de identidade.
3. Disponibilizar scheduler supervisionado e API de registo/desativação por composição, sem loops no Flask.
4. Disponibilizar evento/outbox com idempotência e encaminhamento de destinatários/autorização.
5. Fornecer resolução DNS/conta e controlos de saúde sob política de rede aprovada, e executar testes de contrato do plugin.

## Estado

O SDK v1 mantém incompatibilidade binária/documental para store, scheduler e notificação uniformes. As portas da feature deixam a implementação substituível e os testes independentes. Não ativar o plugin em ambiente operacional até adapters oficiais estarem ligados e validados, worker supervisionado estiver ativo, entrega de eventos estiver comprovada e a política de rede/SSRF tiver sido validada no host.
