# Domain Watcher — requisitos do Core e do Registry

**Referência verificada:** branch remota `feature/atlas-resource-registry`, HEAD `b4f8953859c07d23e61e5b9ad8b62e03b478a03f` (confirmada por `git fetch`); Resource Registry v1 e Core API 1.1.0. Essa revisão foi integrada por merge Git. O plugin usa o SDK público sincronizado; não foram feitas alterações próprias ao Core.

**DW-05:** a branch contém adapter SQLite dedicado ao plugin, configurável apenas por ativação explícita `enable_dev_sqlite=True` e caminho absoluto fornecido pelo host, worker CLI supervisionável, leases e outbox transacional. Isto é uma opção isolada para DEV, não um contrato oficial Core nem validação da composição/backup/monitorização do host. A entrega efetiva de eventos continua bloqueada por dispatcher oficial.

## Responsabilidade atual

Domain Watcher gere domínios, associação domínio-conta, prova TXT, monitores HTTP/HTTPS, estados/incidentes, preferências e manutenção. Não gere servidores, alojamentos, alojamento de domínio, diretórios, bases de dados ou hierarquia de infraestrutura. A ausência do Servers Manager não deve impedir gestão de domínios e monitorização.

## Contratos obrigatórios

### Composição e identidade

- Compor o plugin por `PluginSource` aprovada e Core API 1.1.0; usar Identity, `ClientContext.access_account_id`, políticas do `PluginContext`, autorização, CSRF e AuditSink oficiais.
- Injetar `CoreServices.plugin_ports["domain-watcher"]` com `domain_repository` e portas necessárias às funcionalidades ligadas. Store Domain e Monitor devem ser próprias/isoladas, não a SQLite de outro plugin.
- `account_directory` com `exists` e `service_id` é uma porta host-owned proposta/injetada, não uma API explícita do SDK v1. Valida contas para associação administrativa e resolve o serviço provider para publicação; o browser nunca fornece esse `service_id`.
- `context.resources` pode ser `None`; descoberta partilhada é capacidade opcional e a gestão local continua disponível.

### Resource Registry v1

O manifesto declara somente:

| Recurso | Campos | Estado |
|---|---|---|
| `domain` | `fqdn:string` | Publicável pelo provider Domainer quando `context.resources` existe e há associação a serviço ativo do próprio plugin. |

O manifesto `domain-watcher` também declara `domain-watcher.domain.hosted_on` (`domain` → `hosting`), respeitando o namespace obrigatório `<plugin-id>.<relation>`. O Domainer pode associar um domínio seu a recurso `hosting` existente e ativo na mesma conta; o Registry valida fornecedor/serviço do destino e os scopes do host. Não publica tipos pertencentes ao Servers.

O contrato `ResourceRegistryView` suporta `register`, `update`, `invalidate`, `relate`, `unrelate`, `discover`, `get`, `related` e `discover_services`. Registo exige `account_id`, `service_id` ativo da conta e do provider. Leitura é request-scoped, usa permissão do consumidor e só funciona com scope aprovado pelo host. O Registry não é store operacional e não cria associações conta-serviço.

**Associação Domain→Hosting:** `relate` aceita relação declarada cuja origem pertence ao plugin chamador e destino existente da mesma conta, mesmo quando o destino é publicado por outro provider ativo. A associação é iniciada pelo Domainer, sem escrita sobre o recurso Servers. A seleção do alvo usa ID obtido por descoberta permitida (`discover("hosting", permission=...)`); não há pesquisa por domínio. O host tem de conceder os scopes de leitura/relacionamento. Ver [domain-watcher-servers-migration.md](domain-watcher-servers-migration.md).

### Persistência, tarefas e notificações

| Capacidade | Mínimo obrigatório para operação | Melhorias futuras |
|---|---|---|
| Domain/Monitor storage | Adapter SQLite isolado e opt-in para DEV implementado; inclui transações, FK, migração, resultados, estado, outbox e leases. Integração operacional Core continua bloqueada: não há StoragePort oficial, retenção/backup/restore do host nem validação de composição DEV. | StoragePort SDK genérico, operação backup/restore e métricas do host |
| Scheduler | Worker `domain-watcher-worker` implementado com ciclo independente, exclusão local e lease SQLite entre processos, shutdown por sinal, logs JSON e health check. Não instalado como serviço nem integrado/supervisionado pelo Atlas. | Scheduler oficial ou definição/supervisão do processo pelo host, alerta de health e política de retries |
| Eventos/notificações | Outbox SQLite idempotente e atómico com resultados/estados implementado; eventos estruturados, preferências e supressão preservados. Entrega/dispatcher e resolução oficial de destinatários inexistem no SDK atual. | Sink de notificação oficial, entrega validada e consumer idempotente |
| Diretório de contas | `account_directory` (`exists`, `service_id`) continua porta host-owned proposta/injetada, não contrato explícito SDK; necessária para associação administrativa e publicação por serviço. | Diretório comum SDK/consulta oficial de contas e autorização, se aprovado |
| Domain–Hosting | Endpoints de descoberta, consulta, criação e revogação usam Registry v1; o ID da relação fica em estado do Domain Repository para `unrelate()` após reinício. O host aprova scopes `hosting` e `domain-watcher.domain.hosted_on`. | Pesquisa por FQDN no Registry; reconciliação inicial de relações sem ID de origem persistido |

`MonitorEngine.run_once()` é invocável/testável sem scheduler. `events` em manifesto é metadata apenas. Sem scheduler/outbox/entrega não há monitorização periódica nem notificação operacional.

### Rede e DNS

- DNS TXT/A/AAAA e HTTP(S) precisam de DNS/egress permitidos para o runtime integrado.
- HTTP fixa IP público validado, preserva TLS/SNI, revalida redirects e aplica limites de tempo/tamanho. Controlos independentes sem maioria saudável produzem `UNKNOWN`, não indisponibilidade em massa.
- Testes unitários com adaptadores simulados não comprovam funcionamento do resolver ou da conectividade no DEV.

## Melhorias futuras, não bloqueantes para o inventário local

- API administrativa de política/retention de monitorização;
- controlos de observabilidade em regiões e redes independentes;
- integração com notificação/push oficial depois de existir serviço Atlas;
- operação oficial para obter/remover relação por referência autorizada.

## Estado observado

| Área | Código/branch | Dependência externa |
|---|---|---|
| Domínios, contas e TXT | Implementado; testes sintéticos | Adapters duráveis e diretório Core para operação integrada |
| Monitor HTTP e UNKNOWN | Implementado; testes sintéticos | DNS/egress/controlos no host |
| Resource Registry | Publisher usa `context.resources` v1; manifesto declara `domain` e `domain-watcher.domain.hosted_on` | Composição Atlas deve conceder scopes para publicação/associação; sem Registry os domínios continuam locais |
| Servidores/alojamentos | Removidos do código ativo nesta revisão | Servers Manager é autoridade |
| Domain→Hosting | Descoberta, consulta, associação e revogação explícitas implementadas via Registry | Scopes host para `hosting` e `domain-watcher.domain.hosted_on`; nenhuma pesquisa reversa por FQDN no Registry |
| Período/notificação | `run_once`, worker isolado, leases e outbox durável preparados/testados | Supervisão/configuração pelo host e entrega oficial real |

Não declarar o plugin operacional até persistência durável, scheduler e entrega de notificação estarem integrados e validados. A existência do Registry no DEV não demonstra instalação/ativação do Domainer.

## Validação DW-04

- Suíte focada após alterações finais: 34 testes aprovados. Uma execução completa anterior executou 1.133 testes: 1.116 passaram e 17 foram ignorados. Na repetição após os endpoints de consulta/revogação, dos mesmos 1.133: 1.115 passaram, 17 foram ignorados e falhou `test_panel.Tests.test_navigation_is_consistent` (`/dashboard/domains` devolveu 503). O mesmo teste e os 16 testes de `test_panel` passaram quando executados isoladamente.
- Integração real em processo com `SQLiteResourceRegistry` Core e `PluginContext` oficial: manifesto validado pelo parser oficial, registo `domain`, descoberta `hosting`, relação Domain→Hosting e revogação via `unrelate()` aprovados.
- Consultas DNS reais de leitura a `example.com`: dois TXT e A/AAAA recebidos; não foi criado nem alterado registo DNS. Validação de desafio expirado, uso único e isolamento entre contas permanece coberta por testes automatizados sintéticos.
- Sondagens HTTP pontuais nos endpoints públicos de diagnóstico: 200/404/500, redirect para 200, timeout, TLS inválido, NXDOMAIN e bloqueio de loopback observados. Não foram criados monitores persistentes.
- Três controlos independentes: 2/3 responderam. Pela maioria, a observabilidade continua disponível; casos sintéticos de maioria/perda e estado `UNKNOWN` sem incidente estão testados. Não foi simulada perda real do uplink do Atlas.

Estas validações externas não são operação contínua nem validam DNS de domínio de cliente, egress do ambiente DEV, scheduler ou entrega de notificações.

## Validação DW-05 (branch)

- Suite completa executada com `FLAREBO_LAB=1`: 1.140 testes, zero falhas, 17 ignorados. Foi antes de acrescentar o caso de indisponibilidade do storage; por isso esse caso não entra na contagem da suite completa.
- Validação focada posterior: 63 testes passaram, cobrindo Domainer, SQLite, regressão de painel, dashboard operacional e testes SDK/Resource Registry. Inclui o caso adicional de falha de storage sem resultado/incidente/evento fictício.
- Wheel standalone construída com sucesso e inspecionada: contém `worker.py`, `sqlite_store.py` e `manifest.json`. `git diff --check` passou.
- Causa do 503 intermitente: fixture legada fixa `NOW` na importação, mas `/dashboard/domains` rejeita estado com mais de 180 segundos. Na suíte completa o fixture expira; isoladamente não. Fixture agora atualiza timestamps em cada resposta e existe regressão com relógio cinco minutos avançado.
- A store mantém dados em tabelas próprias (`domains`, `monitors`, `monitor_results`, `plugin_state`, `event_outbox`, `worker_leases`), usa FK/constraints, SQLite `BEGIN IMMEDIATE`, savepoints, `synchronous=FULL` e migração versionada. A chave do desafio continua armazenada como hash no estado do plugin.
- O worker tem entrypoint instalável e teste direto de ciclo; nenhum serviço persistente foi instalado e nenhum worker foi conectado ao Atlas.
- Integração com notificações, supervisor, storage oficial e AccountDirectory permanece pendente. Não foi feita entrega real.
