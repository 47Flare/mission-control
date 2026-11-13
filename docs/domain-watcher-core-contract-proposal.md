# Proposta de integração — Domain Watcher

Referência consultada: `feature/atlas-resource-registry` HEAD `b4f8953859c07d23e61e5b9ad8b62e03b478a03f`, Resource Registry v1.

## Pedidos concretos ao responsável Core/integração

1. **Concluído na DW-04:** sincronizar por merge Git com `origin/feature/atlas-resource-registry` em `b4f8953`; não foi criado fork privado do SDK.
2. Injetar `domain_repository`, `monitor_repository` e `account_directory` através de `CoreServices.plugin_ports["domain-watcher"]`. O adapter de conta valida existência; qualquer resolução do `service_id` do provider deve ser host-owned e nunca vir do pedido browser.
3. Ativar domínio como serviço provider associado às contas autorizadas. O Registry v1 valida serviço/conta/provedor no `register`.
4. Aprovar `resource_read_types=("domain",)` para consumidores e `resource_read_types=("hosting",)` mais `resource_read_relations=("domain-watcher.domain.hosted_on",)` para a associação autorizada. A declaração do manifesto não concede leitura.
5. Aprovar scopes host `resource_read_types=("hosting",)` e `resource_read_relations=("domain-watcher.domain.hosted_on",)` para funções autorizadas. Domainer cria a relação a partir do seu domínio; Servers continua proprietário do recurso hosting.
6. Fornecer storage durável Domain/Monitor e event-state conforme os protocolos existentes, scheduler supervisionado e outbox/dispatcher oficial conforme a tabela de requisitos.

## Contratos da feature

- Publisher Resource Registry: tipo `domain` e metadata `fqdn`; relação `domain-watcher.domain.hosted_on` aponta ao tipo `hosting` sem publicá-lo.
- Domainer não publica nem altera recursos de servidores/hosting.
- Domainer não usa bases, imports ou rotas privadas do Servers.
- Persistência de domínio/monitor, DNS, HTTP, observabilidade, scheduler e EventSink são adapters da feature/host; ver [requisitos](domain-watcher-core-requirements.md).

Eventos estruturados incluem `domain_watcher.incident.opened`, `domain_watcher.incident.recovered`, `domain_watcher.monitor.unknown`, `domain_watcher.monitor.restored`, eventos de verificação/associação/arquivo de domínio e alterações de preferências/manutenção. `events` no manifesto continua metadata e não entrega mensagens.

O plano de retirada e transferência das entidades anteriores está em [domain-watcher-servers-migration.md](domain-watcher-servers-migration.md).
