# Proposta de contratos para Core/integração Atlas

Esta é uma proposta dirigida ao agente responsável pelo Core/integração. Não altera o Core e não presume APIs que o SDK v1 ainda não fornece. A enumeração obrigatória/futura está em [domain-watcher-core-requirements.md](domain-watcher-core-requirements.md).

## Propostas concretas ao responsável Core

1. Disponibilizar bundle host-owned `CoreServices.plugin_ports["domain-watcher"]` com `domain_repository`, `hosting_repository` e `account_directory.exists(account_id)`. Stores devem ser plugin-namespaced, duráveis, transacionais, isoladas da identidade e usar migrações aprovadas. Os Protocols funcionais estão em `domain_watcher/contracts.py`.
2. Quando não forem a mesma store, fornecer `monitor_repository` com gravação atómica concorrente de resultados, transições e outbox pendente. Garantir unicidade de domínio/chave de servidor, máximo de uma atribuição ativa de alojamento por domínio, histórico sem perda, TTL/desafios e retenção configurável.
3. Disponibilizar scheduler supervisionado com `register_periodic(job_name, interval_seconds, callback)`, lifecycle, leases/locks interprocesso, heartbeat, timeout, retry limitado e prevenção de overlap. Callback a registar: `MonitorEngine.run_once`; sem threads/loops no plugin.
4. Disponibilizar `events.emit(event_type, payload, idempotency_key)` durável e assíncrono, com outbox e dispatcher oficial. Entrega falhada não reverte transações; consumidor trata idempotência e `notifications_suppressed`.
5. Para consumidores inter-plugin, compor `DomainWatcherRegistryProvider` versão `1.0.0` e injetá-lo somente a plugins allowlisted na port key `domain-watcher.registry.v1`. Injetar um `RegistryAccessService` request-bound do host, implementado sobre Identity, ClientContext e AuthorizationService. Este serviço não aceita identidade, papel, permissões nem escopo declarados pelo plugin consumidor.
6. Autorizar grants/revogações das permissões documentadas, disponibilizar `account_directory` oficial e estabelecer a política de egress pública necessária ao DNS/HTTP de monitorização. Control targets devem ser configuração host-owned, três ou mais hostnames operados independentemente.

## Contratos feature já definidos

- Persistência de domínio e alojamento: `DomainRepository`, `HostingRepository`.
- Monitorização: `DNSResolver`, `HTTPTransport`, `Observability`, `MonitorRepository` (derivado do protocolo de persistência de monitor) e `Clock`.
- Integração: `AccountDirectory`, `SchedulerPort`, `EventSink`, `RegistryAccessService`.
- Consulta segura: `DomainInventoryPort` e `HostingInventoryPort`; não retornam endpoints administrativos ou referências de infraestrutura.

Estes protocolos são interfaces da feature e não alegações de que o SDK já os implementa. O host continua autoridade de identidade/autorização. O plugin utiliza somente lifecycle, `plugin_ports`, `PluginContext` e `CoreServices` públicos do SDK v1.

## Eventos requeridos

`domain_watcher.incident.opened`, `domain_watcher.incident.recovered`, `domain_watcher.monitor.unknown`, `domain_watcher.monitor.restored`, `domain_watcher.domain.verification_requested`, `domain_watcher.hosting.server.created/updated/archived`, `domain_watcher.hosting.account.assigned/unassigned` e `domain_watcher.hosting.domain.assigned/unassigned`.

Eventos têm payload estruturado com IDs, instante quando aplicável e chave idempotente. Nunca incluem prova TXT, segredo ou credencial. O dispatcher resolve destinatários por conta e autorização, aplica preferência e manutenção, e não entrega notificações atrasadas suprimidas.

## Limites de responsabilidade

Nenhuma tabela privada do Core, import privado, store improvisada, provider DNS fixo, worker local ou entrega simulada em produção. DNS usa resolver configurado pelo host/SO e HTTP liga a IP público validado com TLS/SNI. A integração operacional aguarda os contratos obrigatórios e os respetivos testes de conformidade.
