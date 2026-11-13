# Domain Watcher — manual técnico e estado

## Estado de integração

Implementação na branch `feature/domain-watcher`, compatível com a superfície concreta Core API 1.1.0 / Plugin SDK v1. O plugin usa o lifecycle `create_plugin/register/initialize/shutdown`, `CoreServices.plugin_ports`, políticas do `PluginContext`, identidade, contexto de cliente, auditoria e CSRF do Core. Não importa módulos privados do Core e não altera a sua base de dados.

O plugin ainda **não está operacional no Atlas**. Domain Registry e monitorização requerem adapters de persistência host-owned; execução periódica exige scheduler supervisionado e entrega exige outbox/dispatcher. O Servers Manager não é dependência de composição. Ver [requisitos do Core](domain-watcher-core-requirements.md), [proposta de integração](domain-watcher-core-contract-proposal.md) e [migração Servers](domain-watcher-servers-migration.md).

## Componentes e modelos

| Módulo | Responsabilidade |
|---|---|
| `contracts.py` | Protocolos substituíveis e modelos partilhados |
| `domains.py` | Canonicalização, registo, associação, desafio e prova DNS TXT |
| `dns_resolver.py` | Resolver Linux baseado no `resolv.conf`, TXT/A/AAAA e fallback TCP |
| `monitoring.py` | Transporte/execução HTTP, estado, incidentes, outbox pendente e controlos |
| `monitor_admin.py` | Monitores e janelas de manutenção |
| `preferences.py` | Preferências individuais e administrativas de notificação |
| Resource Registry | Publicação de recursos de domínio através de `context.resources` |
| `plugin.py` | Lifecycle SDK v1, rotas, permissões e UI PT/EN |

Modelos: `Domain` (nome canónico, conta, verificação/arquivo); `Monitor` (URL, frequência, timeout e intervalo HTTP aceite); `ProbeResult` (instante, estado, código, latência e erro); estado de incidente (estado atual, contadores, transições, incidente ativo e eventos pendentes); manutenção UTC; preferências por conta/monitorizador. Servidores, alojamentos e as respetivas associações pertencem ao Servers Manager.

## API HTTP

Prefixo `/domain-watcher`; todas as rotas passam pelas políticas Core e CSRF oficial do host.

| Método e caminho | Permissão | Ação |
|---|---|---|
| `GET /` | `domain-watcher:view` | Dashboard de domínios e monitores; `?format=json` devolve resumo |
| `POST /domains/verification` | `domain-watcher:add` | Gera TXT `_47flare-verification.<domínio>`; desafio hash/expira em 1h |
| `POST /domains/verification/confirm` | `domain-watcher:add` | Consulta DNS TXT e confirma propriedade |
| `POST /domains/<id>/archive` | `domain-watcher:manage` | Arquiva no escopo autorizado |
| `GET /hosting-resources` | `domain-watcher:manage` | Descobre alojamentos permitidos pelo scope Resource Registry do host |
| `GET /domains/<id>/hosting` | `domain-watcher:view` | Consulta a associação ativa no Resource Registry |
| `POST /domains/<id>/hosting` | `domain-watcher:manage` | Associa domínio verificado a alojamento existente via `domain-watcher.domain.hosted_on` |
| `DELETE /domains/<id>/hosting` | `domain-watcher:manage` | Revoga a associação armazenando o ID da relação no estado do Domain Repository |
| `POST /admin/domains` | `domain-watcher:admin` + Superadmin | Registo administrativo |
| `POST /admin/domains/<id>/archive` | `domain-watcher:admin` + Superadmin | Arquivo administrativo |
| `POST /admin/domains/<id>/association` | `domain-watcher:admin` + Superadmin | Associação/transferência de conta |
| `POST /domains/<id>/monitors` | `domain-watcher:manage` | Cria monitor HTTP/HTTPS |
| `GET /monitors/<id>/history` | `domain-watcher:view` | Histórico no escopo ativo |
| `POST /preferences/<scope>` | `domain-watcher:preferences` | Altera preferências próprias; exceções administrativas exigem Superadmin |
| `POST /admin/maintenance` | `domain-watcher:admin` + Superadmin | Define janela UTC semiaberta `[início, fim)` |
| `POST /admin/monitor/run-once` | `domain-watcher:admin` + Superadmin | Ronda manual para diagnóstico |

No pedido administrativo de associação a conta, o ID de conta é validado pelo diretório host. O Core valida autorização; o handler verifica Superadmin e escopo. Para clientes, `ClientContext.access_account_id` é a autoridade, nunca um `account_id` fornecido pelo browser.

## Resource Registry v1

O manifesto `domain-watcher` declara o recurso `domain` (`fqdn`) e a relação `domain-watcher.domain.hosted_on` para tipo `hosting`. O Domainer publica os seus domínios por `context.resources`; a relação liga domínio próprio a alojamento existente, sem alterar o recurso Servers. O host controla `resource_read_types` e `resource_read_relations`. Não há provider/porta privada nem acesso à store de outros plugins. O Registry não oferece pesquisa por FQDN e `related()` não devolve o ID da relação; por isso o adapter Domain guarda esse ID no seu estado durável para permitir revogação após reinício. Associações preexistentes sem esse registo não podem ser revogadas por ID até reconciliação autorizada.

## Eventos e dependências

Os eventos de domínio e monitorização usam nomes tipados, payload estruturado e chave idempotente; são registados pelo `EventSink` injetado ou mantidos pendentes no monitor store. O SDK `events` é metadata, não disponibiliza event bus nem entrega. Preferências e `notifications_suppressed` são avaliadas pela lógica local; o dispatcher e os canais de entrega continuam pendentes.

Dependências substituíveis: `DomainRepository`, `MonitorRepository`, `DNSResolver`, `HTTPTransport`, `Observability`, `AccountDirectory`, `SchedulerPort`, `EventSink` e `context.resources`. A ausência do Servers Manager não impede gestão/prova DNS/monitorização de domínios. Os contratos mínimos de persistência, agendamento e notificações estão em [domain-watcher-core-requirements.md](domain-watcher-core-requirements.md); o inventário removido e sua migração estão em [domain-watcher-servers-migration.md](domain-watcher-servers-migration.md).

## Estados, eventos e manutenção

Estados do monitor: `ONLINE`, `OFFLINE`, `UNKNOWN`, `PAUSED`. Controlos independentes são verificados antes dos sites. Sem maioria saudável, grava-se `UNKNOWN`, sem classificar falhas dos sites. O padrão exige duas falhas para abrir incidente e duas recuperações para fechar. DNS/HTTP timeout e TLS inválido são falhas do destino apenas quando os controlos confirmam observabilidade.

Eventos estruturados: `domain_watcher.incident.opened`, `domain_watcher.incident.recovered`, `domain_watcher.monitor.unknown`, `domain_watcher.monitor.restored`, `domain_watcher.domain.verification_requested` e eventos de associação/arquivo de domínio, preferências e manutenção. Eventos contêm IDs/instantes e chave idempotente, nunca o valor secreto TXT. A manutenção assinala `notifications_suppressed`; o dispatcher oficial ainda deve respeitar esta marca. Sem sink, eventos de monitor ficam pendentes na store. Eventos de auditoria administrativa usam `CoreServices.audit` como fallback.

## Permissões e dependências

Permissões próprias: `domain-watcher:view`, `add`, `manage`, `admin`, `preferences`. Políticas HTTP são registadas no SDK; papel Superadmin é verificado adicionalmente onde indicado. O menu não concede acesso.

Portas: `domain_repository` e diretório host de contas; `monitor_repository`, `dns`, `transport`, `observability/control_targets`, `events`, `scheduler`, `clock` (monitorização e operação conforme a capacidade). `context.resources` publica domínios; a ausência do Registry ou Servers não bloqueia a gestão local de domínios. DNS/HTTP são substituíveis; scheduler, store e entrega não são inventados pelo plugin. Sem monitor store, não há histórico nem execução operacional.

## Testes e limites

Testes usam repositório, DNS, HTTP, controlos, relógio, diretório e eventos simulados. Não consultam DNS público, websites, Core real, SMTP, Atlas nem infraestrutura. O resolver Linux tem testes de protocolo com sockets simulados, mas ainda não foi validado num host Linux integrado. Não foram feitas alterações DNS, SSH/SFTP, configuração de servidor, deploy ou alterações ao Core.

Estado: componentes e contratos da feature implementados; funcionamento do Core bloqueado por persistência oficial, scheduler e outbox/dispatcher. Não declarar operacional até integração e validação conjunta dos três.
