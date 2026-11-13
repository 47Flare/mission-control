# Domain Watcher — manual técnico e estado

## Estado de integração

Implementação na branch `feature/domain-watcher`, compatível com a superfície concreta Core API 1.1.0 / Plugin SDK v1. O plugin usa o lifecycle `create_plugin/register/initialize/shutdown`, `CoreServices.plugin_ports`, políticas do `PluginContext`, identidade, contexto de cliente, auditoria e CSRF do Core. Não importa módulos privados do Core e não altera a sua base de dados.

O plugin ainda **não está operacional no Atlas**. Domain Registry e Hosting Registry requerem adapters de persistência host-owned; a monitorização exige store, DNS, transporte e controlos; a execução periódica exige scheduler supervisionado e a entrega exige outbox/dispatcher. Sem adapters de domínio/alojamento e diretório oficial de contas, a composição falha fechada. Ver [requisitos do Core](domain-watcher-core-requirements.md) e [proposta de integração](domain-watcher-core-contract-proposal.md).

## Componentes e modelos

| Módulo | Responsabilidade |
|---|---|
| `contracts.py` | Protocolos substituíveis e modelos partilhados |
| `domains.py` | Canonicalização, registo, associação, desafio e prova DNS TXT |
| `hosting.py` | Inventário de alojamento, endpoints, associações e histórico |
| `dns_resolver.py` | Resolver Linux baseado no `resolv.conf`, TXT/A/AAAA e fallback TCP |
| `monitoring.py` | Transporte/execução HTTP, estado, incidentes, outbox pendente e controlos |
| `monitor_admin.py` | Monitores e janelas de manutenção |
| `preferences.py` | Preferências individuais e administrativas de notificação |
| `public_api.py` | Provider de consulta versionado para consumidores autorizados |
| `plugin.py` | Lifecycle SDK v1, rotas, permissões e UI PT/EN |

Modelos: `Domain` (nome canónico, conta, verificação/arquivo); `Monitor` (URL, frequência, timeout e intervalo HTTP aceite); `ProbeResult` (instante, estado, código, latência e erro); `HostingServer` (chave/nome, tipo, estado, proprietário físico, gestor operacional, referências e endpoints); `HostingAssignment` (associação conta/servidor ou domínio/servidor, timestamps, metadados e destino efetivo); `DomainRegistryView` e `HostingServerView` (DTOs redigidos); estado de incidente (estado atual, contadores, transições, incidente ativo e eventos pendentes); manutenção UTC; preferências por conta/monitorizador.

Tipos de alojamento: `47FLARE_SHARED`, `47FLARE_DEDICATED`, `CUSTOMER_MANAGED_HOST`, `EXTERNAL_HOSTING`. Estados administrativos: `ACTIVE`, `SUSPENDED`, `ARCHIVED`. A propriedade física e a gestão operacional são campos separados. Uma conta pode ter vários servidores e um servidor várias contas. Um domínio tem no máximo uma atribuição ativa; alterações encerram a anterior sem apagar histórico. Associações e arquivo são transacionais.

Os campos `effective_target_type/ref` permitem descrever quando um domínio termina numa VM/container alojado noutro servidor. Referências de infraestrutura e endpoints administrativos nunca integram DTOs públicos. Endpoints aceites são hostnames/IP públicos; são recusados endereços privados/reservados, nomes internos e portas/caminhos. Metadados não aceitam campos com credenciais, segredos, tokens ou chaves.

## API HTTP

Prefixo `/domain-watcher`; todas as rotas passam pelas políticas Core e CSRF oficial do host.

| Método e caminho | Permissão | Ação |
|---|---|---|
| `GET /` | `domain-watcher:view` | Dashboard de domínios, monitores e alojamento autorizado; `?format=json` devolve resumo |
| `POST /domains/verification` | `domain-watcher:add` | Gera TXT `_47flare-verification.<domínio>`; desafio hash/expira em 1h |
| `POST /domains/verification/confirm` | `domain-watcher:add` | Consulta DNS TXT e confirma propriedade |
| `PATCH /domains/<id>` | `domain-watcher:manage` | Atualiza metadados autorizados |
| `POST /domains/<id>/archive` | `domain-watcher:manage` | Arquiva no escopo autorizado |
| `POST /admin/domains` | `domain-watcher:admin` + Superadmin | Registo administrativo |
| `POST /admin/domains/<id>/association` | `domain-watcher:admin` + Superadmin | Associação/transferência de conta |
| `POST /admin/domains/<id>/archive` | `domain-watcher:admin` + Superadmin | Arquivo administrativo |
| `POST /domains/<id>/monitors` | `domain-watcher:manage` | Cria monitor HTTP/HTTPS |
| `GET /monitors/<id>/history` | `domain-watcher:view` | Histórico no escopo ativo |
| `POST /preferences/<scope>` | `domain-watcher:preferences` | Altera preferências próprias; exceções administrativas exigem Superadmin |
| `POST /admin/maintenance` | `domain-watcher:admin` + Superadmin | Define janela UTC semiaberta `[início, fim)` |
| `GET /hosting-servers` | `domain-watcher:hosting-view` | Servidores do escopo de conta atual |
| `GET /domains/<id>/hosting` | `domain-watcher:hosting-view` | Servidor efetivo de domínio autorizado |
| `GET /admin/hosting-servers` | `domain-watcher:hosting-admin` + Superadmin | Inventário e totais de associações |
| `POST /admin/hosting-servers` | `domain-watcher:hosting-admin` + Superadmin | Cria servidor |
| `PATCH /admin/hosting-servers/<id>` | idem | Atualiza atributos permitidos |
| `POST /admin/hosting-servers/<id>/archive` | idem | Arquiva e termina relações ativas |
| `POST /admin/hosting-servers/<id>/accounts` | idem | Associa servidor a conta existente |
| `DELETE /admin/hosting-servers/<id>/accounts/<account>` | idem | Termina a associação, mantendo histórico |
| `GET /admin/hosting-servers/<id>/associations` | idem | Lista IDs de conta e domínios associados |
| `POST /admin/domains/<id>/hosting` | idem | Define/termina alojamento e destino efetivo |
| `POST /admin/monitor/run-once` | `domain-watcher:admin` + Superadmin | Ronda manual para diagnóstico |

| `POST /admin/domains/<id>/association` | `domain-watcher:admin` + Superadmin | Associa, transfere ou desassocia conta |

No pedido administrativo de domínio/alojamento, os campos de conta/servidor são IDs. O Core valida autorização; o handler verifica Superadmin e existência/escopo do recurso. Para clientes, `ClientContext.access_account_id` é a autoridade, nunca um `account_id` fornecido pelo browser.

## Provider inter-plugin

`DomainWatcherRegistryProvider`, versão `1.0.0`, oferece `list_account_domains`, `get_domain`, `list_account_hosting_servers`, `get_domain_hosting` e `get_hosting_server`. O acesso requer `RegistryAccessService` request-bound, que o Core adapta à identidade, conta ativa e AuthorizationService; não recebe declarações de identidade do chamador. O host deve injetar o provider apenas por allowlist `plugin_ports` (chave proposta `domain-watcher.registry.v1`). Até existir essa composição, nenhum plugin consumidor deve importar este package ou consultar a store.

## Estados, eventos e manutenção

Estados do monitor: `ONLINE`, `OFFLINE`, `UNKNOWN`, `PAUSED`. Controlos independentes são verificados antes dos sites. Sem maioria saudável, grava-se `UNKNOWN`, sem classificar falhas dos sites. O padrão exige duas falhas para abrir incidente e duas recuperações para fechar. DNS/HTTP timeout e TLS inválido são falhas do destino apenas quando os controlos confirmam observabilidade.

Eventos estruturados: `domain_watcher.incident.opened`, `domain_watcher.incident.recovered`, `domain_watcher.monitor.unknown`, `domain_watcher.monitor.restored`, `domain_watcher.domain.verification_requested`, eventos CRUD/arquivo de servidor e eventos de associação de conta/domínio. Eventos contêm IDs/instantes e chave idempotente, nunca o valor secreto TXT. A manutenção assinala `notifications_suppressed`; o dispatcher oficial ainda deve respeitar esta marca. Sem sink, eventos de monitor ficam pendentes na store. Eventos de auditoria administrativa usam `CoreServices.audit` como fallback.

## Permissões e dependências

Permissões próprias: `domain-watcher:view`, `add`, `manage`, `admin`, `preferences`, `hosting-view`, `hosting-admin`, `registry-view`. Políticas HTTP são registadas no SDK; papel Superadmin é verificado adicionalmente onde indicado. O menu não concede acesso.

Portas: `domain_repository`, `hosting_repository`, `account_directory` (obrigatórias para os registos); `monitor_repository`, `dns`, `transport`, `observability/control_targets`, `events`, `scheduler`, `clock` (monitorização e operação conforme a capacidade). DNS/HTTP do plugin são substituíveis; scheduler, store e entrega não são inventados pelo plugin. A UI de registos pode carregar sem adapters de monitorização; sem monitor store, não apresenta histórico nem permite execução operacional.

## Testes e limites

Testes usam repositório, DNS, HTTP, controlos, relógio, diretório e eventos simulados. Não consultam DNS público, websites, Core real, SMTP, Atlas nem infraestrutura. O resolver Linux tem testes de protocolo com sockets simulados, mas ainda não foi validado num host Linux integrado. Não foram feitas alterações DNS, SSH/SFTP, configuração de servidor, deploy ou alterações ao Core.

Estado: componentes e contratos da feature implementados; funcionamento do Core bloqueado por persistência oficial, scheduler e outbox/dispatcher. Não declarar operacional até integração e validação conjunta dos três.
