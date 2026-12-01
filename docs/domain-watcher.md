# Domain Watcher — manual técnico e estado

## CONSOLIDATION 06 — interface e preparação de importação (01-12-2026)

A experiência do Domainer acrescenta pesquisa por domínio/conta, filtros de visibilidade e classificação, e seleção explícita da classificação ao registar um domínio. Os filtros são aplicados sobre a listagem já autorizada pelo serviço do plugin; o contexto e isolamento de conta continuam a ser resolvidos no backend. A navegação mantém o Dashboard Shell do Core e o idioma vem das preferências oficiais de utilizador, com `Accept-Language` como fallback.

O importador em `domain_watcher.domain_importer` prepara planos determinísticos ligados a snapshot, checksum e watermarks; apenas propõe inserções aditivas, preserva estado de ownership, desafios, referências Registry/hosting e secções históricas em blocos; nunca importa monitores nem substitui dados locais existentes. Aprovação exige Superadmin, writer frozen e zero findings de revisão manual. Importação/readback/rollback são transacionais pelo adapter `plugin_storage`; rollback só remove domínios importados sem dependentes e após readback coincidente. Uma marca durável bloqueia unfreeze durante a importação. O provider `DomainOwnershipReadFacade` exige um contexto tipado emitido pelo host após autorização, conta, serviço e estado ativo; não é rota HTTP nem mecanismo autónomo de autenticação.

As rotas de migração do plugin dependem do port Core estar na composição/allowlist aprovada. A validação local usa snapshots e SQLite temporários sintéticos. Não houve importação de dados DEV, ativação do port, publicação, cutover ou remoção de legacy reads. Revisão manual/crosswalk ainda exige fluxo de revisão do host e é recusada; esta versão não está pronta para cutover.

## CONSOLIDATION 04

Preparação local do adapter de snapshot/freeze/dry-run para o candidate Core `core.domain_migration` está em [`domain-consolidation-04.md`](domain-consolidation-04.md). O port não está allowlisted/publicado, não houve execução em DEV nem paridade/cutover; os detalhes e testes estão no relatório.

## Identidade Domainer e CONSOLIDATION 02 (01-12-2026)

A identidade comercial aprovada passa a **Domainer**; os IDs técnicos `domain-watcher`, serviço `domain-watcher.domains`, permissões, tipo Registry `domain` e relação `domain-watcher.domain.hosted_on` ficam preservados. A preparação local de inventário único, reconciliação, desafios TXT e cutover está em [`domain-consolidation-02.md`](domain-consolidation-02.md). O modelo de classificação e migration sidecar v2 foram adicionados apenas no código local; testes sintéticos usam SQLite temporária. Não foi feita importação, consulta de DB Core, migration DEV, freeze/cutover ou publicação.

O plugin continua a ser a autoridade candidata de escrita funcional pós-cutover, mas o Core tem ainda o inventário separado e a sua interface `core.domain_ownership` read-only não fornece export completo. Até existir export autorizado, reconciliação completa e cutover coordenado, a consolidação **não está concluída** e não se assume que já exista uma única autoridade operacional.

As alterações concorrentes de idioma global e templates do Dashboard/histórico foram preservadas na worktree; não fazem parte da preparação de consolidação.

## MC-DOMAIN-LOGS-01 — integração candidata MC-LOGS-02 (28-11-2026)

Relatório detalhado: [`domain-watcher-mc-logs-01.md`](domain-watcher-mc-logs-01.md). A branch 0.2.6 está publicada em `a172dbefd978e456ab880c7e85b95194802333f9`; o deploy DEV pelo helper oficial foi bloqueado antes de alterar o host porque não suporta o subdiretório `domain_watcher/`. O Manager continua em 0.2.5 Active; os testes sintéticos passaram, mas o percurso live na Central Logs ainda não foi validado.

- Core DEV confirmado pela ferramenta oficial MC-DEVOPS-01: release `atlas-mc-logs-02-a4c7ea7`, Core e worker ativos, health HTTP 200; Plugin Manager reporta Domain Watcher **0.2.5 Active**. Esta branch prepara a candidata **0.2.6**; ainda não instalada.
- Contrato normativo: Core `feature/mc-logs-02`, commit `e343230441e9cad51b2150ab906e6545212dd2de`, `docs/core/PLUGIN_AUDIT_LOG_CONTRACT_V1.md`. `context.services.audit.emit(event, fields)` é a escrita durável; `emit_log` é best-effort técnico. O Core vincula `source_plugin`, ator, conta autenticada e correlation ID; o plugin não os envia.
- Eventos auditáveis duráveis: `configuration.changed`, `operation.denied`, `incident.opened`, `incident.resolved`. Eventos técnicos: `domain.state_changed`, `probe.failed`, `operation.failed` e `event.delivery_failed`. O Core prefixa os códigos com `domain-watcher.` e apresenta os streams `audit`/`log` na Central.
- Metadados limitados aos campos allowlisted do contrato. IDs de domínio/monitor/incidente são representados por `resource_hash`; URLs, FQDN, IDs de conta, payloads, exceções e segredos não são emitidos. `reason_code=admin_authorization_denied` é usado para recusas explícitas de role no plugin. Recusas feitas antes do handler pelas políticas Core mantêm-se na auditoria Core, sem evento duplicado do plugin.
- A emissão de auditoria não publica `incident.opened`/`incident.resolved` através de `context.events`. O fluxo N01 existente continua a emitir apenas os quatro eventos declarados no manifesto e retém retries na outbox; as auditorias seguem o sink separado. Falhas na publicação Core Events geram um log técnico best-effort e não removem a outbox.
- Sucessos HTTP normais não geram eventos. Falhas OFFLINE geram `probe.failed`; perda de observabilidade mantém o estado `UNKNOWN` e só regista transição se o estado mudar, nunca um falso incidente do website.
- Testes focados desta candidata: `test_domain_watcher_audit.py`, `test_domain_watcher.py`, `test_domain_watcher_sqlite.py` e `test_domain_watcher_core_adapters.py`; resultado mais recente 59 aprovados. A suite completa (1.166 testes, 17 ignorados) passou antes do teste adicional de retry de entrega, que passou depois no conjunto focado. A instalação 0.2.6, registos na Central Logs live e validação autenticada do percurso incidente → Core → Logs continuam pendentes até publicação oficial.

## MC-PLUGIN-AUTONOMY-01 — verificação de instalação DEV (26-11-2026)

- Plugin Manager em `https://mc.47flare.com/dashboard/admin/plugins`: `domain-watcher` instalado, compatível e `Atual=Ativo`, `Pretendido=Ativo`, `Aplicado=Ativo`, versão **0.2.4**. A candidata local 0.2.5 não está instalada.
- O dashboard do plugin em `https://mc.47flare.com/domain-watcher/` carregou dados reais (plugin/worker/scheduler ativos, três controlos configurados, dois monitores; última verificação `example.com` HTTP 200, 91 ms). A vista apresentada não contém menu, pesquisa nem dock do Dashboard Shell; a integração visual candidata de 0.2.5 não foi validada nem publicada.
- A wheel local 0.2.5 tem SHA-256 `ebeef7c1469c0b67a7ca80c66a574998a74d9a64ba816b0e39ce3a6410f047ba`; o hash não foi aprovado pelo host nem comparado com artefacto instalado.
- A instalação **não foi iniciada**. A documentação de instalação standalone exige artefacto aprovado e hash, backup SQLite Online Backup API, alteração host-owned do catálogo, ação autenticada no Plugin Manager e nova composição/restart. A G62 permanece explicitamente laboratorial. Não foi encontrado nos contratos consultados um mecanismo de lock exclusivo de deploy. A release Core ativa e a ausência de outro deploy não foram confirmadas por canal host; por isso não foram feitos backup operacional, escrita, restart ou alteração de catálogo.
- O procedimento local de acesso ao node1 invoca `plink` como `root` com uma chave privilegiada e shell remoto arbitrário. Não foi utilizado: não corresponde a privilégios limitados ao plugin. O pedido mínimo ao operador/host é uma identidade de deploy supervisionada e auditada, limitada a staging/aprovação desta wheel, backup consistente, alteração da entrada do `domain-watcher`, solicitação no Manager e restart apenas do standalone; deve existir um lock exclusivo observável ou acordo de coordenação com todos os deployers. Sem isso, manter 0.2.4 ativo.
- Não houve teste automatizado nesta missão; foram feitas inspeções read-only da página do Manager e do Dashboard e cálculo local do SHA-256. Esta candidata permanece não instalada.

## MC-DOMAIN-UX-01 — integração visual do Shell (26-11-2026)

- Distribuição candidata: `0.2.5` (manifesto e `pyproject.toml` alinhados). Wheel construída e inspecionada em `devdata/wheels/47flare_domain_watcher-0.2.5-py3-none-any.whl`; SHA-256 `ebeef7c1469c0b67a7ca80c66a574998a74d9a64ba816b0e39ce3a6410f047ba`. Os três templates (incluindo o partial de estilos) estão no artefacto. Não instalada nem ativa no DEV; `0.2.4` continua a ser a versão previamente instalada segundo o histórico de integração.
- A página do Dashboard e a página de histórico usam o partial oficial `templates/_nav.html` e `/dashboard/preferences.js`, apresentando uma única pesquisa e uma única dock.
- Os componentes de domínio e histórico têm CSS limitado ao escopo `.dw-shell-page` / `.dw-content`, com tokens visuais próximos do Shell; não existe CSS global genérico do plugin.
- O partial recebe o catálogo de ferramentas do context processor do Core; o contexto de cliente vem exclusivamente de `context.services.client_context`. Logout só é exposto quando rota Core e adapter de autenticação estão disponíveis. Permissões, endpoints de monitorização e handlers não foram alterados.
- Testes automatizados: suite consolidada — 1.145 passaram, 17 ignorados. Teste focado do lifecycle/template passou, incluindo a renderização única da pesquisa/dock e a página de histórico.
- Browser: pré-visualização sintética local revista em desktop (1265 px) e móvel (390 px); menu do Shell aberto e verificado. O teste local não usa sessão nem dados reais.
- A instalação publicada do plugin **não foi feita**: a rota `/domain-watcher/` em `https://47flare.com` devolveu 404. O runner `dev/run_local.py` também não monta este plugin. A branch da funcionalidade Atlas usa `/domain-watcher` e necessita de composição/instalação oficial do Plugin Manager; a instalação direta no Dashboard legado ou substituição de ficheiros do host seria incompatível com a fronteira de arquitetura. Esta alteração melhora a interface no package, mas ainda não pode ser considerada entregue no DEV publicado.
- Rollback do código na branch é o commit pai desta alteração; não foi necessário backup/restauro operacional porque não houve escrita nem instalação no host DEV.

## Estado de integração

Versão `0.2.4` instalada e ativa no DEV, compatível com Plugin Contract v1.0 / Core API 1.1.0 e Resource Registry v1. O manifesto declara quatro policies N01 `in_app`. A integração de notificação ainda **não está operacional**: a composição DEV não expõe `core.events` ao worker do plugin; os eventos permanecem na outbox privada e o painel N01 não regista eventos recebidos. A proposta de integração pede ao responsável do catálogo a allowlist oficial de `core.events`; não se alterou o Core nem o catálogo manualmente.

**Monitorização HTTP real validada no DEV em 15-11-2026 (release então ativa 0.2.1):** controlos configurados em 3 destinos; domínio administrativo `example.com` associado à conta sintética `Atlas Admin Audit Account 20261113`; um monitor `https://example.com/`, frequência de 60 segundos. Foram observados dez resultados persistidos, todos HTTP 200 / ONLINE, entre 90 e 110 ms, em intervalos de cerca de 60–61 s. O worker oficial foi reiniciado depois do segundo resultado; domínio, associação, monitor e histórico mantiveram-se e os ciclos continuaram após o restart. O recurso `domain` aparece publicado no Resource Registry. A prova DNS permanece “Não”, corretamente: o registo administrativo não prova posse do domínio. O dispatcher oficial N01 foi publicado depois, mas a 0.2.1 não declarava policies notificáveis; a integração está implementada na candidata 0.2.4 e aguarda validação após instalação host-side. Não foram enviados emails.

**Atualização DW-09 — validação real de incidentes e recuperação:** ver [`domain-watcher-dw09-operational-validation.md`](domain-watcher-dw09-operational-validation.md) para os resultados e as limitações da nova ronda. Foram observados respostas reais 500 e 404, abertura após falhas consecutivas, recuperação após dois 200 e persistência do incidente durante reinício do worker. Foi acrescentada à candidata 0.2.2 a apresentação do incidente atual/anterior (ID, abertura, recuperação e duração) no Dashboard e na resposta JSON do histórico. Essa revisão ainda não foi instalada no DEV.

**DW-09B — timeout:** a 0.2.3 corrigiu deadlines por IP/DNS e serialização dos controlos que podiam exceder o limite rígido da task do worker. A suíte completa passou (1.159 testes, 17 ignorados), e a sequência real local ao endpoint controlado persistiu dois timeouts, incidente, recuperação e dois eventos no outbox SQLite. Esta correção mantém-se na 0.2.4.

**DW-10 — dispatcher:** 0.2.4 declara as policies N01 `incident.opened`, `incident.recovered`, `monitor.unknown` e `monitor.restored`, apenas no canal `in_app`; email não é declarado nem enviado. Os eventos incluem `account_id`/`service_id`, ids do domínio/monitor/incidente e chaves idempotentes por transição. A validação automática e o ensaio manual controlado confirmaram dois timeouts reais persistidos, um incidente, dois HTTP 200 de recuperação e fecho do mesmo incidente. Contudo, no Atlas a outbox do plugin ainda contém eventos pendentes e o painel N01 mostra zero recebidos. A composição/allowlist não disponibiliza `context.events` ao plugin. O contrato N01 do SDK está implementado, mas a aceitação pelo dispatcher está bloqueada até o catálogo oficial expor `core.events`; nenhuma alteração manual foi feita ao catálogo/Core. Preferências individuais continuam sob responsabilidade do Atlas. Mute administrativo local e manutenção sinalizam `notifications_suppressed`; falha de leitura silencia só a notificação, não os probes. `UNKNOWN` não gera indisponibilidade falsa do website. Após o ensaio, o URL público e os preview URLs do Worker controlado foram desligados na UI oficial; o Worker permanece implantado, sem remoção.

A UI só apresenta monitorização ativa depois de confirmar plugin, worker, scheduler, três controlos e um resultado recente. O formulário permite criar domínios sem associação quando não existe uma conta elegível, mas assinala que estes não serão publicados no Registry. Ver [requisitos do Core](domain-watcher-core-requirements.md), [proposta de integração](domain-watcher-core-contract-proposal.md) e [migração Servers](domain-watcher-servers-migration.md).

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
| `POST /preferences/<scope>` | `domain-watcher:preferences` + Superadmin | Define silenciamento local do monitor; preferências individuais são geridas em `/dashboard/notifications/preferences` pelo Atlas |
| `POST /admin/maintenance` | `domain-watcher:admin` + Superadmin | Define janela UTC semiaberta `[início, fim)` |
| `POST /admin/monitor/run-once` | `domain-watcher:admin` + Superadmin | Ronda manual para diagnóstico |

No pedido administrativo de associação a conta, o ID de conta é validado pelo diretório host. O Core valida autorização; o handler verifica Superadmin e escopo. Para clientes, `ClientContext.access_account_id` é a autoridade, nunca um `account_id` fornecido pelo browser.

## Resource Registry v1

O manifesto `domain-watcher` declara o recurso `domain` (`fqdn`) e a relação `domain-watcher.domain.hosted_on` para tipo `hosting`. O Domainer publica os seus domínios por `context.resources`; a relação liga domínio próprio a alojamento existente, sem alterar o recurso Servers. O host controla `resource_read_types` e `resource_read_relations`. Não há provider/porta privada nem acesso à store de outros plugins. O Registry não oferece pesquisa por FQDN e `related()` não devolve o ID da relação; por isso o adapter Domain guarda esse ID no seu estado durável para permitir revogação após reinício. Associações preexistentes sem esse registo não podem ser revogadas por ID até reconciliação autorizada.

## Eventos e dependências

Eventos de domínio e monitorização usam nomes tipados, payload estruturado e chave idempotente; ficam no outbox do plugin quando não há sink apto. O Core também oferece publisher/outbox tipado, mas exige contexto de operação autorizado; não há dispatcher, consumidores nem resolução de destinatários para o worker. Preferências e `notifications_suppressed` são avaliadas localmente; não há envio de email.

Dependências substituíveis: `DomainRepository`, `MonitorRepository`, `DNSResolver`, `HTTPTransport`, `Observability`, `AccountDirectory`, `SchedulerPort`, `EventSink` e `context.resources`. Se `core.plugin_storage` estiver presente, o adapter usa apenas `connect()` e `transaction(mode="IMMEDIATE")` desse handle; as migrations decorrem em `initialize`, não em `register`. A opção SQLite por caminho só é ativada explicitamente pelo host em DEV e não deve coexistir com o storage oficial.

### Worker e persistência DEV

O ciclo está declarado no manifesto como `probe`, intervalo 60 s/timeout 30 s, e o plugin chama `context.register_periodic_task` com `MonitorEngine.run_once`. O host executa a tarefa no worker oficial separado do Gunicorn. Na validação DW-08, os ciclos completaram em intervalos de 60–61 s; após restart do worker, a tarefa voltou a correr e o Dashboard mostrou novo heartbeat e resultado. O CLI independente é ferramenta de teste/compatibilidade e não deve abrir store privada do Core.

O adapter de storage oficial usa `core.plugin_storage` com migrações e transações; a store SQLite em ficheiro é apenas fallback opt-in para DEV e não coexistiu com o storage oficial. O domínio, associação, monitor e três resultados reais foram lidos depois de reiniciar o worker; isto valida persistência entre reinícios do worker, sem testar restart do Core. A operação depende das cópias e retenção do host. A entrega do outbox é at-least-once com chave idempotente; sem dispatcher não há ack/entrega externa.

## Estados, eventos e manutenção

Estados do monitor: `ONLINE`, `OFFLINE`, `UNKNOWN`, `PAUSED`. Controlos independentes são verificados antes dos sites. Sem maioria saudável, grava-se `UNKNOWN`, sem classificar falhas dos sites. O padrão exige duas falhas para abrir incidente e duas recuperações para fechar. DNS/HTTP timeout e TLS inválido são falhas do destino apenas quando os controlos confirmam observabilidade.

Eventos estruturados: `domain_watcher.incident.opened`, `domain_watcher.incident.recovered`, `domain_watcher.monitor.unknown`, `domain_watcher.monitor.restored`, `domain_watcher.domain.verification_requested` e eventos de associação/arquivo de domínio, preferências e manutenção. Eventos contêm IDs/instantes e chave idempotente, nunca o valor secreto TXT. A manutenção assinala `notifications_suppressed`; o dispatcher oficial ainda deve respeitar esta marca. Sem sink, eventos de monitor ficam pendentes na store. Eventos de auditoria administrativa usam `CoreServices.audit` como fallback.

## Permissões e dependências

Permissões próprias: `domain-watcher:view`, `add`, `manage`, `admin`, `preferences`. Políticas HTTP são registadas no SDK; papel Superadmin é verificado adicionalmente onde indicado. O menu não concede acesso.

Portas: `domain_repository` e diretório host de contas; `monitor_repository`, `dns`, `transport`, `observability/control_targets`, `events`, `scheduler`, `clock` (monitorização e operação conforme a capacidade). `context.resources` publica domínios; a ausência do Registry ou Servers não bloqueia a gestão local de domínios. DNS/HTTP são substituíveis; scheduler, store e entrega não são inventados pelo plugin. Sem monitor store, não há histórico nem execução operacional.

## Testes e limites

Os testes automatizados usam repositório, DNS, HTTP, controlos, relógio, diretório e eventos simulados; não consultam DNS público, websites, Core real, SMTP, Atlas nem infraestrutura. Separadamente, a validação DW-08 fez três pedidos HTTPS reais a `https://example.com/` pelo worker Atlas. O resolver Linux tem testes de protocolo com sockets simulados. Não foram feitas alterações DNS, SSH/SFTP, configuração de servidor ou alterações ao Core.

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

## DW-08 — snapshot da candidata antes da instalação (15-11-2026; superado)

### Funcionalidades implementadas

- Dashboard administrativo e histórico em `domain_watcher/templates/domain_watcher_dashboard.html` e `domain_watcher/templates/domain_watcher_history.html` reutilizam o partial de navegação oficial `templates/_nav.html` do Shell Core (menu, pesquisa, dock, conta, idioma/tema) e o script oficial `/dashboard/preferences.js`; não duplicam a navegação. A página passa ao partial somente o catálogo já autorizado pelo context processor do Shell, o contexto de conta resolvido pelo serviço Core, token CSRF e indicador de logout quando rota e adapter de autenticação estão presentes. Os estilos usam tokens visuais do Shell, mas estão delimitados a `.dw-shell-page` / `.dw-content` para não interferirem com outros plugins. Os formulários Superadmin cobrem adicionar/editar/arquivar domínios, associação a conta, criação/edição/ativação de monitores, intervalo/timeout, preferências e janelas de manutenção. Usam rotas/policies existentes e `core_csrf_token`; as operações exclusivas de Superadmin não são renderizadas para clientes. Alterar o FQDN invalida a prova DNS anterior.
- Definição de controlos permanece no ecrã oficial de configurações do plugin, gerado pelo Core a partir do schema do manifesto. O manifesto declara três URLs e timeout 1–5 s. O adapter valida HTTPS, três hostnames distintos, resolução para endereços públicos, fixa os IPs, bloqueia SSRF e impõe timeout; uma maioria de 2/3 basta. Sem configuração completa, erro de configuração/maioria, o motor usa `UNKNOWN`.
- O estado API/HTML apresenta plugin ativo, heartbeat de worker escrito no callback, tarefa declarada/observada, controlos configurados/saudáveis, monitores, última ronda e resultado com código/latência/instante. `fully_operational` requer evidência recente de cada etapa. A composição só consegue inferir atividade do scheduler de um callback recente; não há um sinal de health de scheduler independente.
- A página inclui indicação de publicação `domain`, derivada da referência persistida pelo plugin. Registo, atualização e invalidação passam por `context.resources`; nunca pelo Resource Registry como store operacional.

### Testes e validação ainda em falta

Wheel candidata `47flare_domain_watcher-0.2.0-py3-none-any.whl`, SHA-256 `600d5bd46f5a7bb614c2663b09541f56bedacbd1e40edccff896ae1dfa8f1d54`; inclui o template nomeado sem colisões. Harness verified-wheel local: estado explicitamente enabled, root do Blueprint correto, rota `/domain-watcher/` 200 e `/core/health` 200.

Em 15-11-2026, **45 testes focados** (`test_domain_watcher*.py`) e **1.151 testes completos** passaram; 17 foram ignorados. A suíte local simula rede, store, Registry e dispatcher. Durante a implementação os testes revelaram colisão de nome de template e heartbeat omitido no caminho scheduler de compatibilidade; ambos foram corrigidos.

A snapshot acima representa apenas o estado antes da instalação. A validação final e os limites atuais estão no início deste documento e em [requisitos/evidência do Core](domain-watcher-core-requirements.md).

## DW-08 — operação confirmada no Atlas DEV (15-11-2026)

- Wheel `47flare_domain_watcher-0.2.1-py3-none-any.whl`, SHA-256 `06dace55f5cab14d43f0eefff69779d19407d7e81b7b09121efc3b9bd5a86ca2`; versão instalada visível no Plugin Manager como Current=Desired=Applied=Active, compatível.
- Controlos configurados pelo formulário oficial Superadmin: `https://core.47flare.com/core/health`, `https://www.google.com/generate_204`, `https://www.cloudflare.com/cdn-cgi/trace`; timeout 3 s. O Dashboard mostrou 3/3 configurados durante os ciclos.
- O domínio `example.com` foi criado pela UI administrativa, associado à conta de auditoria sintética e publicado no Resource Registry. A prova DNS continua Não; não se alterou DNS.
- Um único monitor `https://example.com/`, frequência de 60 s. O histórico confirmou dez verificações reais de 04:37:44 a 04:46:54 UTC, todas HTTP 200/ONLINE, com latências entre 90 e 110 ms e intervalos de cerca de 60–61 s. A terceira verificação ocorreu depois do restart do worker e confirma a recuperação do ciclo e dos dados persistidos.
- O worker systemd oficial permaneceu `active`, `NRestarts=0`; o callback retomou com heartbeat novo após restart. A tabela do Dashboard mostra domínio, associação, `Resource Registry=Sim`, monitor ONLINE e resultado recente.
- Falhas HTTP 500, timeout, incidente após duas falhas, recuperação após dois sucessos, idempotência/outbox e `UNKNOWN` foram exercitados pelos testes simulados. Não havia endpoint de falha controlado apropriado no Atlas; não provocámos falhas em `example.com` nem em terceiros. Não foram enviados emails.
- Testes nesta versão: 45 Domain Watcher focados; suíte completa 1.151 aprovados, 17 ignorados, zero falhas. A suite inclui testes de isolamento por conta; a demonstração runtime usou só a conta sintética.
- O dispatcher oficial, entrega de notificações, teste de restart do processo Core e restore operacional permanecem fora do que esta integração validou.
