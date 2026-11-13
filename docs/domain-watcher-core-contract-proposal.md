# Proposta de integração — Domain Watcher

Referência consultada: `feature/atlas-resource-registry` HEAD `b4f8953859c07d23e61e5b9ad8b62e03b478a03f`, Resource Registry v1.

## Pedidos concretos ao responsável Core/integração

1. **Concluído na DW-04:** sincronizar por merge Git com `origin/feature/atlas-resource-registry` em `b4f8953`; não foi criado fork privado do SDK.
2. **Persistência:** aprovar `enable_dev_sqlite=True` e `sqlite_path` absoluto num port bundle DEV dedicado (adapter já incluído nesta branch) ou injetar `domain_repository`/`monitor_repository` oficiais. A solução durável oficial deve prometer transações multi-entidade, unicidade, isolamento/concorrência, migrations, backup/restore, estado namespaced, resultados e outbox persistente. Nunca partilhar tabela/db interno de outro plugin. A opção SQLite privada desta branch é só DEV e exige que o host crie o diretório, proteja e salvaguarde o ficheiro.
3. Injetar `account_directory` através de `CoreServices.plugin_ports["domain-watcher"]`. O adapter de conta valida existência; qualquer resolução do `service_id` do provider deve ser host-owned e nunca vir do pedido browser. O contrato mínimo é `exists(account_id) -> bool`, `service_id(account_id, provider_id) -> active service id | None`, com autorização e isolamento de conta delegados às APIs oficiais.
4. Ativar domínio como serviço provider associado às contas autorizadas. O Registry v1 valida serviço/conta/provedor no `register`.
5. Aprovar `resource_read_types=("domain",)` para consumidores e `resource_read_types=("hosting",)` mais `resource_read_relations=("domain-watcher.domain.hosted_on",)` para a associação autorizada. A declaração do manifesto não concede leitura.
6. Aprovar scopes host `resource_read_types=("hosting",)` e `resource_read_relations=("domain-watcher.domain.hosted_on",)` para funções autorizadas. Domainer cria a relação a partir do seu domínio; Servers continua proprietário do recurso hosting.
7. **Worker:** aceitar o entrypoint `domain-watcher-worker` sob o supervisor escolhido pelo Atlas, configurar `DOMAIN_WATCHER_WORKER_FACTORY=modulo:funcao`, path persistente exclusivo e intervalo 60 s. Requisitar health liveness/readiness, restart-on-failure, shutdown gracioso e captura de logs. Não é necessário scheduler no Core se o host suportar este processo independente.
8. **Notificações:** publicar `EventSink` oficial com `emit(event_type, payload, idempotency_key)` e garantias do ack, dispatcher assíncrono, resolução de destinatários autorizada, retry/backoff e dead-letter/alerta. O outbox nesta branch grava eventos atómicos no SQLite, mas não os entrega por si só; o consumer deve deduplicar pela chave idempotente.

## Estado DW-05

- Nesta branch: SQLite isolado e explicitamente ativável para DEV, worker entrypoint independente, leases, logs/health e outbox durável com retry.
- Bloqueado no Core/host: storage oficial/backup/restore; ativação e supervisão real do worker no Atlas; EventSink/dispatcher e entrega real; AccountDirectory oficial.
- Nenhuma mudança ao Core é pedida para validar protótipo DEV isolado. A integração definitiva requer aprovar as portas acima e evitar acesso a tabelas privadas.

## Contratos da feature

- Publisher Resource Registry: tipo `domain` e metadata `fqdn`; relação `domain-watcher.domain.hosted_on` aponta ao tipo `hosting` sem publicá-lo.
- Domainer não publica nem altera recursos de servidores/hosting.
- Domainer não usa bases, imports ou rotas privadas do Servers.
- Persistência de domínio/monitor, DNS, HTTP, observabilidade, scheduler e EventSink são adapters da feature/host; ver [requisitos](domain-watcher-core-requirements.md).

Eventos estruturados incluem `domain_watcher.incident.opened`, `domain_watcher.incident.recovered`, `domain_watcher.monitor.unknown`, `domain_watcher.monitor.restored`, eventos de verificação/associação/arquivo de domínio e alterações de preferências/manutenção. `events` no manifesto continua metadata e não entrega mensagens.

O plano de retirada e transferência das entidades anteriores está em [domain-watcher-servers-migration.md](domain-watcher-servers-migration.md).
