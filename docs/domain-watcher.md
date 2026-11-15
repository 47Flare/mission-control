# Domain Watcher — manual técnico e estado

## Estado de integração

Implementação na branch `feature/domain-watcher`, candidata à versão `0.2.0`, compatível com Plugin Contract v1.0 / Core API 1.1.0, Resource Registry v1 e APIs SDK v1 observadas na tree DEV `atlas-plugin-worker-composition-c5f0bfc`. Usa lifecycle `create_plugin/register/initialize/shutdown`, ports `core.plugin_storage`, `core.account_context`, `core.account_directory`, `context.resources` e tarefa declarativa `context.register_periodic_task`. A versão instalada no DEV continua a ser 0.1.2 até publicação e aplicação oficial da nova wheel. Não importa módulos privados do Core e não altera a sua base de dados.

O plugin permanece **não operacional para monitorização no Atlas** enquanto a candidata 0.2.0 não estiver instalada, os controlos não forem configurados, e não existirem website com resultados reais persistidos e verificados após restart. A página observada no DEV ainda serve 0.1.2 e mostra o painel anterior. O dispatcher de notificações também não está disponível; eventos continuam no outbox. Ver [requisitos do Core](domain-watcher-core-requirements.md), [proposta de integração](domain-watcher-core-contract-proposal.md) e [migração Servers](domain-watcher-servers-migration.md).

## Componentes e modelos

| Módulo | Responsabilidade |
|---|---|
| `contracts.py` | Protocolos substituíveis e modelos partilhados |
| `domains.py` | Canonicalização, registo, associação, desafio e prova DNS TXT |
| `dns_resolver.py` | Resolver Linux baseado no `resolv.conf`, TXT/A/AAAA e fallback TCP |
| `monitoring.py` | Transporte/execução HTTP, estado, incidentes, outbox pendente e controlos |
| `sqlite_store.py` | Store SQLite privada do plugin, migração, transações, resultados, estado, outbox e leases |
| `core_adapters.py` | Adapta diretório/contexto de contas e resolução de serviço do Resource Registry v1 |
| `worker.py` | Entrypoint supervisionável independente dos handlers HTTP, rondas periódicas e health local |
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
| `POST /admin/domains/<id>/edit` | `domain-watcher:admin` + Superadmin | Edita FQDN; limpa prova DNS anterior |
| `POST /admin/domains/<id>/archive` | `domain-watcher:admin` + Superadmin | Arquivo administrativo |
| `POST /admin/domains/<id>/association` | `domain-watcher:admin` + Superadmin | Associação/transferência de conta |
| `POST /domains/<id>/monitors` | `domain-watcher:manage` | Cria monitor HTTP/HTTPS |
| `POST /monitors/<id>/edit` | `domain-watcher:manage` | Altera URL, intervalo, timeout, gama HTTP e estado ativo |
| `GET /monitors/<id>/history` | `domain-watcher:view` | Histórico no escopo ativo |
| `POST /preferences/<scope>` | `domain-watcher:preferences` | Altera preferências próprias; exceções administrativas exigem Superadmin |
| `POST /admin/maintenance` | `domain-watcher:admin` + Superadmin | Define janela UTC semiaberta `[início, fim)` |
| `POST /admin/monitor/run-once` | `domain-watcher:admin` + Superadmin | Ronda manual para diagnóstico |

No pedido administrativo de associação a conta, o ID de conta é validado pelo diretório host. O Core valida autorização; o handler verifica Superadmin e escopo. Para clientes, `ClientContext.access_account_id` é a autoridade, nunca um `account_id` fornecido pelo browser.

## Resource Registry v1

O manifesto `domain-watcher` declara o recurso `domain` (`fqdn`) e a relação `domain-watcher.domain.hosted_on` para tipo `hosting`. O Domainer publica os seus domínios por `context.resources`; a relação liga domínio próprio a alojamento existente, sem alterar o recurso Servers. O host controla `resource_read_types` e `resource_read_relations`. Não há provider/porta privada nem acesso à store de outros plugins. O Registry não oferece pesquisa por FQDN e `related()` não devolve o ID da relação; por isso o adapter Domain guarda esse ID no seu estado durável para permitir revogação após reinício. Associações preexistentes sem esse registo não podem ser revogadas por ID até reconciliação autorizada.

## Eventos e dependências

Eventos de domínio e monitorização usam nomes tipados, payload estruturado e chave idempotente; ficam no outbox do plugin quando não há sink apto. O Core também oferece publisher/outbox tipado, mas exige contexto de operação autorizado; não há dispatcher, consumidores nem resolução de destinatários para o worker. Preferências e `notifications_suppressed` são avaliadas localmente; não há envio de email.

Dependências substituíveis: `DomainRepository`, `MonitorRepository`, `DNSResolver`, `HTTPTransport`, `Observability`, `AccountDirectory`, `SchedulerPort`, `EventSink` e `context.resources`. Se `core.plugin_storage` estiver presente, o adapter usa apenas `connect()` e `transaction(mode="IMMEDIATE")` desse handle; as migrations decorrem em `initialize`, não em `register`. A opção SQLite por caminho só é ativada explicitamente pelo host em DEV e não deve coexistir com o storage oficial.

### Worker e persistência DEV

O ciclo está declarado no manifesto como `probe`, intervalo 60 s/timeout 30 s, e o plugin chama `context.register_periodic_task` com `MonitorEngine.run_once`. O host disponibiliza uma unidade systemd oficial fora do Gunicorn, porém a validação DW-07 confirmou que a unidade falha ao compor a release aprovada e está parada após a tentativa. Portanto, não há ciclos automáticos confirmados. O CLI independente é ferramenta de teste/compatibilidade e não deve abrir store privada do Core.

O adapter de storage oficial usa `core.plugin_storage` com migrações e transações; a store SQLite em ficheiro é apenas fallback opt-in para DEV e não deve coexistir com o storage oficial. Testes simulados confirmam incidentes/outbox após reabertura, migração atómica e lease concorrente, mas a persistência do host não foi validada. A operação requer backup e política de retenção do host. A entrega é at-least-once com chave idempotente: se o sink aceitar e o processo cair antes do ack, o mesmo evento pode ser reenviado; o consumidor tem de deduplicar.

## Estados, eventos e manutenção

Estados do monitor: `ONLINE`, `OFFLINE`, `UNKNOWN`, `PAUSED`. Controlos independentes são verificados antes dos sites. Sem maioria saudável, grava-se `UNKNOWN`, sem classificar falhas dos sites. O padrão exige duas falhas para abrir incidente e duas recuperações para fechar. DNS/HTTP timeout e TLS inválido são falhas do destino apenas quando os controlos confirmam observabilidade.

Eventos estruturados: `domain_watcher.incident.opened`, `domain_watcher.incident.recovered`, `domain_watcher.monitor.unknown`, `domain_watcher.monitor.restored`, `domain_watcher.domain.verification_requested` e eventos de associação/arquivo de domínio, preferências e manutenção. Eventos contêm IDs/instantes e chave idempotente, nunca o valor secreto TXT. A manutenção assinala `notifications_suppressed`; o dispatcher oficial ainda deve respeitar esta marca. Sem sink, eventos de monitor ficam pendentes na store. Eventos de auditoria administrativa usam `CoreServices.audit` como fallback.

## Permissões e dependências

Permissões próprias: `domain-watcher:view`, `add`, `manage`, `admin`, `preferences`. Políticas HTTP são registadas no SDK; papel Superadmin é verificado adicionalmente onde indicado. O menu não concede acesso.

Portas: `domain_repository` e diretório host de contas; `monitor_repository`, `dns`, `transport`, `observability/control_targets`, `events`, `scheduler`, `clock` (monitorização e operação conforme a capacidade). `context.resources` publica domínios; a ausência do Registry ou Servers não bloqueia a gestão local de domínios. DNS/HTTP são substituíveis; scheduler, store e entrega não são inventados pelo plugin. Sem monitor store, não há histórico nem execução operacional.

## Testes e limites

Testes usam repositório, DNS, HTTP, controlos, relógio, diretório e eventos simulados. Não consultam DNS público, websites, Core real, SMTP, Atlas nem infraestrutura. O resolver Linux tem testes de protocolo com sockets simulados, mas ainda não foi validado num host Linux integrado. Não foram feitas alterações DNS, SSH/SFTP, configuração de servidor, deploy ou alterações ao Core.

Estado da validação DW-07 em 14-11-2026: Plugin Manager confirma `Current=Desired=Applied=Active`, compatível, versão 0.1.1. A UI está montada, mas mostra “Os adapters de monitorização ou o scheduler ainda não estão operacionais” e zero domínios/monitores. O worker systemd falha no arranque, com `StandaloneConfigurationError: an approved plugin distribution is unavailable or invalid`; a unidade executa o módulo Core a partir da release antiga `atlas-ticker-host-allowlist-c5978b5`, diferente da release ativa indicada pelo host. O worker foi parado após a tentativa para impedir reinícios repetidos. Não foram criados domínio/monitor; não há migration confirmada, ciclos, resultados, incidentes, eventos outbox ou publicação Registry observados em runtime. Não houve DNS, pedidos HTTP a terceiros nem emails nesta validação. Ver [requisitos/evidência do Core](domain-watcher-core-requirements.md). O plugin não está operacional.

Testes locais DW-07: 49 testes focados de domínio/adapters/storage/Registry aprovados; suíte completa do repositório executada com 1.147 testes, 17 ignorados e zero falhas. São testes locais/simulados, não comprovam integração host.

Diagnóstico DW-07B: distribuição instalada `47flare-domain-watcher==0.1.1` tem entry point e manifesto coerentes; a tarefa declarada continua em 60 s e não há dependências obrigatórias. A release nova alinha `current/app` do Core web e worker, mas o journal do worker mostra `worker_composition_not_applied` no guard de consistência do Core antes do scheduler/callback. O estado do Manager indicado pelo operador (`Desired=Active`, `Applied=Disabled`, `plugin_not_enabled`) explica o bloqueio; não há evidência que atribua a causa ao código do plugin. A aplicação oficial do estado ainda não foi feita: o browser exigiu login Superadmin, pelo que aguarda reautenticação do operador. Ports não foram exercitados, worker continua sem ciclos e nenhum domínio/monitor foi criado.

Correção DW-07B após inspeção autenticada: o Plugin Manager mostrava `initialization_failed`; o Core journal localiza a falha na criação do Flask Blueprint sob o verified importer. A aplicação agora fornece o root com `importlib.resources.files(__package__)`, seguindo o padrão oficial do SDK. A wheel 0.1.2 construída e os testes locais/verified-wheel passam, mas ainda não está instalada no Atlas DEV. Plugin Manager e worker ainda precisam de composição ativa com esta versão antes da validação operacional.

## DW-07B — estado operacional após correção (14-11-2026)

A causa do `initialization_failed` era a criação de `Blueprint` sem `root_path` sob o verified importer do Atlas. A versão 0.1.2 fornece `root_path=str(importlib.resources.files(__package__))`, como nos exemplos oficiais do SDK. Não foi alterado o Core.

A wheel `47flare_domain_watcher-0.1.2-py3-none-any.whl` (SHA-256 `b123940224987680dd930acb5c85ae2f32ec69ca6fb787ef873b891358b92c30`) foi instalada offline na venv standalone após backup consistente do catálogo e das duas SQLite; ambos os backups passaram `PRAGMA integrity_check`. Após restart do Core, o Plugin Manager apresentou `Current=Desired=Applied=Active`, versão `0.1.2`, compatível. A unidade oficial do worker ficou `active`, sem reinícios, e sobreviveu a um restart limpo.

Entre 21:44:18 e 21:51:21 UTC foram observadas 8 conclusões `plugin_task_finished`, com intervalos de 60–61 segundos, incluindo uma após o restart do worker às 21:50:30. Isto comprova composição e execução periódica do callback sem falha. Os ciclos não tinham monitores, pelo que não constituem verificações HTTP de websites.

A página do plugin continua a mostrar a mensagem de adapters/scheduler indisponíveis porque o HTML e a resposta JSON codificam `operational: false` e apresentam sempre a mensagem, independentemente do estado real. Trata-se de uma falha de apresentação no plugin; a observação do worker contradiz essa mensagem. Deve ser corrigida numa alteração seguinte.

Não foi criado `example.com`, monitor ou resultado. A UI autenticada não oferece formulário de criação; as rotas disponíveis são POST JSON protegidos por sessão/CSRF e não há, nesta sessão, cliente oficial de API com capacidade de escrita. Não se contornou a proteção nem se escreveu diretamente na store. Além disso, os três destinos independentes de observabilidade A/B/C estão vazios na configuração oficial. O motor exige maioria de pelo menos três controlos saudáveis; sem isso, qualquer monitor seria guardado como `UNKNOWN` e nenhum pedido seria enviado ao URL monitorizado. Não foram inventados destinos de terceiros nem enviados pedidos a `example.com`.

Assim, o ciclo periódico está integrado e validado; a integração do `core.plugin_storage` permitiu compor e executar leituras do repositório nos ciclos vazios, mas persistência de domínio/resultados após restart ainda não foi exercitada. Resource Registry, incidentes e outbox permanecem sem dados. Isolamento e revogação continuam cobertos por testes locais, não por validação operacional com duas contas.

Testes locais desta versão: 49 focados aprovados; suite aplicável: 1.147 aprovados e 17 ignorados. O harness local carregou a wheel através do verified-wheel loader com rota e Core health 200. A branch publicada é `feature/domain-watcher`, commit `9187ae5`.

## DW-08 — candidata 0.2.0 (15-11-2026)

### Funcionalidades implementadas

- Dashboard PT/EN responsivo em `domain_watcher/templates/domain_watcher_dashboard.html`; o nome distinto evita colisão com o template administrativo `dashboard.html` do Core. Os formulários Superadmin cobrem adicionar/editar/arquivar domínios, associação a conta, criação/edição/ativação de monitores, intervalo/timeout, preferências e janelas de manutenção. Usam rotas/policies existentes e `core_csrf_token`; as operações exclusivas de Superadmin não são renderizadas para clientes. Alterar o FQDN invalida a prova DNS anterior.
- Definição de controlos permanece no ecrã oficial de configurações do plugin, gerado pelo Core a partir do schema do manifesto. O manifesto declara três URLs e timeout 1–5 s. O adapter valida HTTPS, três hostnames distintos, resolução para endereços públicos, fixa os IPs, bloqueia SSRF e impõe timeout; uma maioria de 2/3 basta. Sem configuração completa, erro de configuração/maioria, o motor usa `UNKNOWN`.
- O estado API/HTML apresenta plugin ativo, heartbeat de worker escrito no callback, tarefa declarada/observada, controlos configurados/saudáveis, monitores, última ronda e resultado com código/latência/instante. `fully_operational` requer evidência recente de cada etapa. A composição só consegue inferir atividade do scheduler de um callback recente; não há um sinal de health de scheduler independente.
- A página inclui indicação de publicação `domain`, derivada da referência persistida pelo plugin. Registo, atualização e invalidação passam por `context.resources`; nunca pelo Resource Registry como store operacional.

### Testes e validação ainda em falta

Wheel candidata `47flare_domain_watcher-0.2.0-py3-none-any.whl`, SHA-256 `600d5bd46f5a7bb614c2663b09541f56bedacbd1e40edccff896ae1dfa8f1d54`; inclui o template nomeado sem colisões. Harness verified-wheel local: estado explicitamente enabled, root do Blueprint correto, rota `/domain-watcher/` 200 e `/core/health` 200.

Em 15-11-2026, **45 testes focados** (`test_domain_watcher*.py`) e **1.151 testes completos** passaram; 17 foram ignorados. A suíte local simula rede, store, Registry e dispatcher; não acede a sistemas externos nem comprova a instalação no Atlas. Durante a implementação os testes revelaram colisão de nome de template e heartbeat omitido no caminho scheduler de compatibilidade; ambos foram corrigidos.

A instância Atlas observada nesta missão continua em 0.1.2, sem os formulários DW-08; controlos não configurados e nenhum novo domínio/monitor foi criado. Não se fizeram probes públicos nem se enviaram emails. A missão só pode ser declarada concluída após publicar e instalar 0.2.0, aplicar a configuração, registar `example.com` apenas em conta demo autorizada, confirmar pelo menos um ciclo automático HTTPS, histórico/storage e Resource Registry após restart do worker e exercitar incidente/outbox por endpoint controlado. Não declarar operacional até existir essa evidência real.
