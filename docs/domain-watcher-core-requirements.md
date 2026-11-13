# Domain Watcher — requisitos do Core e do Registry

**Referência verificada:** branch `feature/atlas-resource-registry`, HEAD `b4f8953859c07d23e61e5b9ad8b62e03b478a03f` (limpa no momento da inspeção); Resource Registry v1 e Core API 1.1.0. A branch Domain Watcher está baseada num SDK anterior e não contém o Registry no seu Core local. Não se copiou nem alterou Core.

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

O contrato `ResourceRegistryView` suporta `register`, `update`, `invalidate`, `relate`, `unrelate`, `discover`, `get`, `related` e `discover_services`. Registo exige `account_id`, `service_id` ativo da conta e do provider. Leitura é request-scoped, usa permissão do consumidor e só funciona com scope aprovado pelo host. O Registry não é store operacional e não cria associações conta-serviço.

**Limite Domain→Hosting:** a v1 não oferece pesquisa por domínio nem relação cross-provider iniciada pelo consumidor. `relate` exige tipo de relação declarado pela origem e a relação só pode ser criada pelo fornecedor do recurso de origem. Como o Domain pertence ao Domainer e Hosting ao Servers, não há operação contratual para o Domainer administrar essa associação mantendo Servers como autoridade única. Não se declara nem cria relação substituta até haver decisão de autoridade/contrato compatível. O detalhe histórico está em [domain-watcher-servers-migration.md](domain-watcher-servers-migration.md).

### Persistência, tarefas e notificações

| Capacidade | Mínimo obrigatório para operação | Melhorias futuras |
|---|---|---|
| Domain/Monitor storage | Repositórios duráveis, transacionais, isolamento por conta, concorrência/CAS, unicidade canónica, TTL/uso único de desafio, retenção e recuperação | Store genérica no SDK, se publicada |
| Scheduler | Callback idempotente, lease/lock, sem overlap, timeout/retry limitado, heartbeat e shutdown | Métricas e execução multi-região |
| Eventos/notificações | Outbox durável/idempotente, dispatch assíncrono, resolução autorizada de destinatários, preferências e supressão durante manutenção | Canais push/móveis e destinos independentes |

`MonitorEngine.run_once()` é invocável/testável sem scheduler. `events` em manifesto é metadata apenas. Sem scheduler/outbox/entrega não há monitorização periódica nem notificação operacional.

### Rede e DNS

- DNS TXT/A/AAAA e HTTP(S) precisam de DNS/egress permitidos para o runtime integrado.
- HTTP fixa IP público validado, preserva TLS/SNI, revalida redirects e aplica limites de tempo/tamanho. Controlos independentes sem maioria saudável produzem `UNKNOWN`, não indisponibilidade em massa.
- Testes unitários com adaptadores simulados não comprovam funcionamento do resolver ou da conectividade no DEV.

## Melhorias futuras, não bloqueantes para o inventário local

- API administrativa de política/retention de monitorização;
- controlos de observabilidade em regiões e redes independentes;
- integração com notificação/push oficial depois de existir serviço Atlas;
- contrato v2 ou operação host-mediated para associação Domainer→Hosting com autoridade Servers.

## Estado observado

| Área | Código/branch | Dependência externa |
|---|---|---|
| Domínios, contas e TXT | Implementado; testes sintéticos | Adapters duráveis e diretório Core para operação integrada |
| Monitor HTTP e UNKNOWN | Implementado; testes sintéticos | DNS/egress/controlos no host |
| Resource Registry | Publisher usa `context.resources` v1 quando disponível; manifesto declara `domain` | SDK local desta branch ainda não contém `context.resources`; sincronizar revisão Atlas atual. Sem Registry, domínios continuam locais, sem publicação |
| Servidores/alojamentos | Removidos do código ativo nesta revisão | Servers Manager é autoridade |
| Domain→Hosting | Sem implementação ativa | Limite Registry v1; requer contrato/decisão de autoridade |
| Período/notificação | Engine/eventos estruturados preparados | Scheduler, store/outbox e entrega oficial |

Não declarar o plugin operacional até persistência durável, scheduler e entrega de notificação estarem integrados e validados. A existência do Registry no DEV não demonstra instalação/ativação do Domainer.
