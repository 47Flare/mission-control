# Ticker — requisitos para integração Atlas

**Estado (2026-11-28):** Ticker 1.4.5 instalado e ativo no Core standalone DEV CT 47000. Commit de código `332c268dcd5173dd6d5ecf02b137f6ffa4cb70a4`; publicação de documentação e evidência de instalação segue em commit próprio.

## MC-TICKER-ASSIGN-01 — Atribuição segura

- O Ticker 1.4.5 persiste uma referência SHA-256 da identidade Core atribuída, com migração plugin-owned v2 e índice de consulta. Os formulários não aceitam identificadores fornecidos pelo browser: o administrador autenticado escolhe “atribuir a mim/reassumir” ou “retirar responsável”. Uma nova atribuição por outro Superadmin faz takeover e emite `ticket.reassigned`.
- Ações de atribuição e filtros administrativos exigem `ticker:manage` global e autorização atual `ticker:manage` no contexto da conta do ticket; o Core protege também as rotas POST. Clientes não recebem ações nem filtram por responsável. A consulta de tickets continua filtrada pela conta e valida grants por conta.
- Emissão MC-LOGS-02: `ticket.assigned`, `ticket.reassigned` e `ticket.unassigned`; metadados contêm apenas operação, permissão, estado e hash do ticket. O histórico guarda ações e rótulos genéricos, sem a identidade destino. O painel apresenta “A mim”, “Outro administrador” ou “Sem responsável”; referências de identidade não são expostas na UI.
- **Dependência pública do Atlas:** o contrato de identidade disponível fornece `current_identity()` e diretório de contas, mas não oferece diretório/resolvedor de utilizadores administrativos ativos, labels seguros, nem validação de um administrador alvo. Assim, atribuir a um administrador específico diferente do utilizador atual não pode ser implementado com segurança sem uma porta oficial. Não foram criados utilizadores no plugin nem consultados dados internos do Core. O fluxo self-assign/takeover e desatribuição está implementado; picker nominal fica pendente dessa API.
- Transportes IMAP/SMTP e workers permanecem desligados. A publicação operacional desta versão depende do procedimento host-owned autorizado e de validação autenticada no DEV; testes locais cobrem domínio, rotas simuladas, grants, isolamento e auditoria.
- Build local da wheel `47flare_ticker_plugin-1.4.5-py3-none-any.whl`: SHA-256 `3e77d9a5a0502b7b392fe27405ab9cab7e3471d1cf6adf69a87f28e655fbaed6`; instalada numa venv Python 3.11.9, `pip check` limpo, entry point `ticker_gateway:create_plugin` resolvido e workers inativos. Suite Ticker 118 aprovada; suite completa do checkout 464 aprovada (17 skips).
- Instalação host-owned DEV: executor oficial `plugin-dev.ps1 deploy` confirmou payload idêntico (30 membros), hash da wheel e predecessor 1.4.4, criou backup `/opt/47flare-core-standalone/backups/plugin-ticker-20261128T064702Z` com 13 cópias SQLite e venv anterior para rollback, e instalou 1.4.5 com health OK. Estado posterior: Core/worker ativos, health 200 e Plugin Manager Ticker Desired=Applied=1.4.5. A release Core reportada antes era `atlas-mc-resource-diagnostics-02-7bb59b3`; a verificação posterior reportou `atlas-sftp-repository-fix-01-34352fa`. O executor do deploy verificou estabilidade da release durante a sua própria janela; não foram feitas alterações ao Core.
- O fluxo de atribuição foi comprovado em testes de domínio e rotas sintéticas, não através de sessão autenticada no Dashboard DEV. IMAP/SMTP e workers de email permaneceram desativados; não houve envio real nem criação de usuários.
**Branch:** `agent/ticker`
**Commit inicial da auditoria:** `ab18f91d1bd9b422b5382c3a10b7b22f6defe9ae`; implementação atual continuada nos commits posteriores da mesma branch.
**Contratos consultados:** Core Plugin Contract v1.0 / API `1.1.0`, Resource Registry v1, Configuration v1 e Generic Plugin Host Capabilities v1 em `feature/atlas-generic-plugin-host-capabilities`, commit `59f77b64ebc822129f52534307232389a0e620a1`. No release DEV atualmente ativo, o catálogo do loader aprova as host capabilities Ticker descritas abaixo.

## Resumo da auditoria e estado

O checkout contém dois níveis que não devem ser confundidos:

- O módulo legado do Dashboard está em `support.py`, `email_manager.py` e nas rotas/templates antigas. Está acoplado à aplicação, identidade/sessão, SQLite e configuração do host. A lógica pode servir de referência, mas não pode ser importada como runtime do plugin.
- `ticker_gateway/` é o package independente em evolução. Inclui parser MIME limitado, modelos/serviços de gateway, portas tipadas, idempotência, fila/reconciliação, auditoria e fixtures de migrations sintéticas. A distribuição e o carregamento lazy têm validações laboratoriais documentadas.

| Classe | Componentes | Decisão |
|---|---|---|
| A — reutilizável diretamente | parser MIME limitado e sanitização textual; modelos e contratos independentes; algoritmo de chave de origem baseado em mailbox/UIDVALIDITY/UID; reserva/idempotência e estados explícitos de submissão; fixtures sintéticas de esquema e testes concorrentes | Manter dentro de `ticker_gateway`, rever com testes a cada adaptação; nenhum destes elementos constitui transporte real ou autorização. |
| B — reutilizável após adaptação | regras históricas de número público `47FL-…`, threading por `Message-ID`/`In-Reply-To`/`References`, deduplicação, cursores IMAP, triagem e reconciliação; lógica de tickets/mensagens/notas/estados em `support.py`; templates e interação no Dashboard | Recuperar regras e casos de teste, reimplementar contra portas do plugin e identidade/contexto fornecidos pelo Core. Validar transações, isolamento, mensagens públicas versus notas e autorização no momento da operação. |
| C — obsoleto/incompatível | inicialização Flask/BO, autenticação/sessão, autorização, configuração e segredos legacy; rotas ligadas diretamente ao Dashboard; SQL/tabelas partilhadas do módulo Support; execução automática não supervisionada | Não transportar para o plugin. Substituir por lifecycle/PluginContext e portas aprovadas pelo host. |

Na auditoria inicial G41, o package ainda não fornecia UI, store de tickets nem transportes. A continuação implementou domínio, UI, migrations SQLite plugin-owned, adapters IMAP/SMTP, outbox, triagem e templates. A atualização DEV abaixo confirma a instalação e a composição do loader; não comprova o fluxo autenticado de tickets nem qualquer transporte real.

## Lacunas genéricas do Core

### 1. Configuração declarativa e segredos

**Disponível no contrato consultado:** Configuration v1 valida `configuration_schema`, gera a UI do Core e fornece uma vista scoped em `context.settings`. O manifesto Ticker declara os 14 campos IMAP/SMTP e segredos opcionais; o plugin usa apenas `get()` e `get_secret()`. A composição local testou guardar e recuperar valores sintéticos; configuração de host e transportes reais permanecem inativos.

**Limite operacional:** a configuração não ativa fontes, grants, polling ou envio. A wheel declara os 14 campos; a UI de configuração live requer sessão Superadmin para validação visual. O round-trip dos segredos foi testado apenas com dados sintéticos.

### 2. Persistência isolada por plugin

**Contrato no Core DEV:** o catálogo estático do loader ativo aprova `core.plugin_storage` e `core.account_context` para o Ticker. A wheel não abre bases internas do Core nem reutiliza tabelas de outros plugins. A instalação não foi usada para ler registos operacionais nem criar tickets live.

**Implementação Ticker:** usa o handle scoped do host, executa migrations versionadas em transação `IMMEDIATE` e mantém constraints/locking duráveis. A reinicialização sintética mantém os dados; desativação não limpa a store conforme o contrato. Política de backups/purge é do host.

**Segurança/testes:** negar caminhos/IDs de tenant fornecidos pelo browser; provar isolamento entre contas e plugins, transações atómicas, concorrência, restart, backup/restore e ausência/desativação do plugin sem perda de dados.

### 3. Integração universal de email e templates

**Falta:** `email_integrations` é metadata. Não existe serviço universal de envio/templates para plugins. O Ticker não deve depender de Maily ou APIs específicas do Stalwart.

**Interface proposta:** opcional `EmailTransportPort` genérica do host (ou adapter próprio IMAP/SMTP no Ticker quando os segredos forem entregues pelo mecanismo oficial), com capacidades e resultados explícitos: aceite, rejeitado, incerto; TLS com validação de certificados; destinatário/remetente canónico conforme política; limites e timeout. Templates podem ser recursos do próprio plugin até existir contrato genérico para templates.

**Segurança/testes:** nenhum envio em `initialize`; não enviar notas internas; aceitação SMTP não equivale a entrega; timeout após possível submissão fica incerto e não é repetido cegamente; TLS inválido falha; erros não revelam credenciais; testes com servidor/mock local apenas.

### 4. Execução de tarefas supervisionadas

**Falta:** o lifecycle v1 é síncrono e não define scheduler/worker supervisionado. O Ticker atual recusa intencionalmente `workers_enabled=True` e `WorkerRuntime.start()`; não iniciar threads/processos no Core.

**Interface proposta:** registo declarativo de tarefa com chave, intervalo/limites e handler do plugin; host controla start/stop, lease/concorrência, heartbeat, timeout, shutdown e estado. Entrega de trabalho fora do processo web é preferível; se o host executar no mesmo processo, deve ser supervisionado e limitado.

**Segurança/testes:** configuração desativada por defeito; apenas plugin ativo e autorizado agenda; dois workers não processam a mesma lease; restart retoma cursores; backoff em falhas; desligar plugin pára novas execuções; ausência do plugin não afeta health do Core.

## Declaração e limites

O manifesto declara os campos de configuração suportados pela Configuration v1. `features`, `permissions`, `services`, `navigation`, `configuration`, `email_integrations` e `ai_actions` não ativam serviços por si. O Ticker não declara worker operacional nem integração de email ativa.

O manifesto mantido em `ticker_gateway/manifest.json` é a referência atual para permissões, navegação e os 14 campos declarativos. Listar permissões não concede grants. A integração deve usar `PluginContext`, autorização Core reavaliada em cada pedido e CSRF central nos métodos mutáveis.

## Dependências e passos host-side para o DEV

No início desta integração, as capacidades eram apenas declaradas na branch Atlas. A verificação do release ativo mostrou entretanto o catálogo do loader com as portas Ticker aprovadas. Estado e pendências atuais:

1. A distribuição 1.4.3 está instalada no venv standalone; o loader Core resolveu o manifesto e entry point oficiais com as portas aprovadas.
2. O serviço `47flare-core-standalone.service` reiniciou e permaneceu ativo na mesma release Core. O `/core/health` público respondeu 200.
3. Sem sessão, as rotas `/ticker/`, `/ticker/triage` e `/dashboard/admin/plugins/ticker/settings` responderam 401. Isto confirma a exigência de autenticação, mas não substitui a leitura autenticada de `Desired`/`Applied`, permissões efetivas, navegação e conteúdo da UI.
4. Continua pendente validar o Plugin Manager e o fluxo completo com uma conta sintética isolada, sem consultar tickets de clientes. É necessária sessão Superadmin e identidade/conta de teste autorizada.
5. IMAP/SMTP reais e workers continuam inativos; não foram introduzidas configurações nem enviados emails.

O contrato de workers supervisionados continua indisponível. Manter IMAP/SMTP e workers desligados. O Ticker conserva adapters e templates locais, sem dependência de Maily ou Stalwart.

## Atualização desta implementação

- A distribuição `47flare-ticker-plugin` 1.4.3 mantém compatibilidade com Python `>=3.11`; inclui registo explícito de permissões, integração das páginas com o Shell do Dashboard e triagem avançada apenas para operadores autorizados.
- A interface Ticker consome o partial `_nav.html` e o catálogo autorizado `dashboard_shell_tools` do Dashboard Shell Core. A navegação global expõe apenas Tickets; gateway, triagem e outbox ficam em “Administração avançada” na interface de tickets, com autorização `ticker:manage` preservada.
- A triagem é uma ferramenta exclusivamente administrativa para mensagens recebidas sem associação segura. O Superadmin pode pesquisar tickets candidatos e associar, rejeitar ou arquivar. O código e as ações de fila estão implementados, mas a ingestão IMAP e workers automáticos permanecem desligados; portanto, não é apresentada como funcionalidade de atendimento comercial ativa.
- Limite de contrato visual: o SDK não fornece atualmente uma API pública de layout/template para plugins. A composição usa o partial do Shell do host e o contexto autorizado existente; uma API pública de composição de layout permitiria eliminar a dependência do nome do template interno.
- Build local de 2026-11-26: wheel `47flare_ticker_plugin-1.4.3-py3-none-any.whl`, CPython 3.11.9, `pip check` limpo, loader Atlas local aprovado; composição sintética do Shell devolveu `/ticker/` e `/ticker/triage` com 200, dock e pesquisa presentes e transportes IMAP/SMTP inativos. SHA-256: `cbf088d144efd10d894aac58f6a1c1a3f06122aee6ac8e98e494e5ea8500cb42`.
- Sonda DEV read-only de 2026-11-26: `https://47flare.com/dashboard/` e `https://core.47flare.com/core/health` responderam 200; `/ticker/` e `/dashboard/admin/plugins` no Core responderam 401 sem sessão. Não foi possível validar a UI autenticada nem executar instalação/ativação. Nenhuma escrita foi feita no host. A reversão do artefacto é reinstalar a wheel anterior 1.4.1; esta mudança não altera esquema nem dados.
- O catálogo base mantém a distribuição `47flare-ticker-plugin`, entry point `ticker = ticker_gateway:create_plugin`, manifesto em `ticker_gateway/manifest.json`, módulo `ticker_gateway` e as portas host `core.plugin_storage` e `core.account_context`. A aprovação é mantida pelo loader host, não pelo manifesto.
- O Ticker usa o handle isolado fornecido em `core.plugin_storage`, com migrations versionadas e transacionais, e o resolver oficial `core.account_context`. Falta storage implica ausência de operações ticket (sem fallback para caminho local). O Resource Registry usa `context.resources.own_services(...)`; além de `ticket`, o manifesto declara `ticket_thread` e `ticker.ticket.has_thread`. Os IDs públicos do Registry são guardados numa tabela plugin-owned e resolvidos por conta ativa/tipo antes de qualquer handler resource-scoped.
- O Plugin Manager exige correspondência entre navegação declarada e registada. O Ticker regista Tickets como entrada global; Gateway, Triagem e Outbox são destinos internos avançados, acessíveis apenas através da interface Superadmin.
- Sonda pública read-only em 2026-11-13: `https://core.47flare.com/core/health` respondeu 200 (`{"status":"ok"}`); `/ticker/` e `/admin/ticker/status` responderam 404 (rotas do Ticker não montadas); `/dashboard/admin/plugins/ticker/settings` e o índice de plugins responderam 401 sem autenticação. Não foram usadas credenciais nem efetuadas escritas.

- O contrato Atlas `PLUGIN_HOST_CAPABILITIES_V1.md` (commit `59f77b64ebc822129f52534307232389a0e620a1`) está integrado: o Ticker utiliza `core.plugin_storage` como handle plugin-scoped, `core.account_context` para ações Superadmin por conta e `context.resources.own_services(...)` para obter associações próprias. As tabelas de domínio migram com versão dentro de transação `IMMEDIATE`; ativação sem a capacidade de storage não usa fallback local.
- O manifesto agora declara `configuration` e `configuration_schema` v1 para os campos de transporte, incluindo segredos opcionais. A leitura usa exclusivamente `context.settings.get()` e `context.settings.get_secret()`; não usa `context.config` nem `context.secrets`. Os adapters podem ser construídos sem iniciar ligações; dispatch e polling permanecem desligados.
- As rotas cliente são autorizadas com identidade e contexto de conta atual. A vista Superadmin resolve o contexto de cada conta através de `core.account_context`; falha fechada para conta inativa, falta de grant ou erro do host. O ID do browser é apenas entrada não confiável para o resolver Core, nunca origem de um `ClientContext` fabricado pelo plugin.
- A gestão de configuração e segredos passa pelo formulário e pela vista scoped do Core. A ativação de fontes/grants e a operação dos transportes continuam sujeitas à autorização do host; o Ticker não inicia workers nem liga ao email no lifecycle.
- A outbox, tentativas, leases, estados `pending/sending/accepted/rejected/uncertain/reconciled`, triagem e decisões têm de residir no repository plugin-owned. O Core/host precisa de aprovar o lifecycle que permite ao próprio operador chamar dispatch; retry automático e workers ficam desligados. Após crash em estado `sending`, o repository converte lease expirado em `uncertain`; nunca requeue automaticamente.
- O Core/host deve fornecer verificação atual do destinatário e identidade remetente por ticket/conta antes de criar outbox e imediatamente antes de submeter SMTP (`ticker.email_recipient_authorizer`). Sem esta decisão server-side, a submissão é recusada, mesmo que um Superadmin tenha acesso ao ticket.
- O Resource Registry v1 é integrado via `context.resources.own_services(...)`. O Ticker obtém o `service_id` associado ao próprio plugin, declara tipos `ticket` e `ticket_thread` e a relação `ticker.ticket.has_thread`; regista apenas referências opacas e metadados allowlisted (número público, estado, prioridade e contagem pública de mensagens). Uma tabela plugin-owned, migration 4, associa os IDs devolvidos pelo Registry aos tickets locais. Handlers resolvem a referência por tipo e conta ativa; um ID local, referência de outro tipo ou outra conta nunca é aceite. Sem associação/serviço ativo, o registo falha de forma controlada e não inventa IDs. A aprovação host destes novos type/relation IDs ainda não foi confirmada.
- O plugin agora tem rotas próprias para tickets, mas a declaração de capacidades não cria grants. A composição e a política de grants precisam de permitir `ticker:view/create/reply/manage/admin`; o Core deve revalidar cada pedido e resolver contexto da conta. O worker continua desativado: falta o contrato de tarefas supervisionadas.
- As respostas públicas são gravadas numa outbox durável; a submissão SMTP só ocorre por dispatch explícito, após autorização atual do destinatário. Não há despacho automático, retry automático ou worker. A recuperação de submissões ambíguas exige reconciliação manual com evidência e nunca reenvia automaticamente.
- O contrato host capabilities está validado por composição sintética local contra o checkout `59f77b6`; a wheel foi instalada no Core DEV e resolvida pelo loader oficial. Continua sem integração autenticada nem operação real de IMAP/SMTP.

## Trabalho independente já executado

- Domínio de tickets, store SQLite isolada com outbox/triagem/cursor, reservas e estados duráveis, templates de email, UI cliente/admin, UI de triagem/outbox, adapters IMAP/SMTP TLS e testes concorrentes/recuperação.
- Nenhum transporte real ou worker foi iniciado; configuração ausente mantém as capacidades inertes. O package não importa o Core internamente.
- A instalação standalone já ocorreu. A integração autenticada de UI e os testes de fluxo live permanecem pendentes; a composição sintética local continua a cobrir tickets, autorização, Shell e estado desativado.

## MC-LOGS-02 — Plugin Audit and Technical Events v1.0

- Contrato consultado em `feature/mc-logs-02`, documento `docs/core/PLUGIN_AUDIT_LOG_CONTRACT_V1.md`, conteúdo identificado pelo GitHub SHA `9d1071b392e1824e7dd026555346a6d1e05ebb94`. A API é `context.services.audit.emit(event, fields)` para eventos duráveis e `emit_log(...)` para diagnóstico técnico best-effort. A origem do plugin, ator, conta e correlation ID são atribuídos pelo Core. A Central é read-only em `/dashboard/admin/logs-audit`; o contrato não exige alterações ao Core nem registo do plugin.
- O Ticker liga eventos de criação, resposta registada no ticket, nota interna, estado, prioridade, encerramento e recusas de autorização ao sink Core. Metadados limitam-se a operation, permission, state, resource type e hash SHA-256 do ID do ticket. Não são enviados assunto, corpo, notas internas, endereços, IDs crus ou texto de exceção.
- Falhas excepcionais de processamento/entrega do gateway usam `emit_log` best-effort, sem mensagem, destinatário ou segredo. Triagem normal de mensagens não autenticadas continua um resultado de segurança esperado e não é registada como falha técnica. IMAP, SMTP e workers permanecem desligados.
- A funcionalidade de atribuição de tickets não existe no domínio/UI Ticker atual (não há assignee nem ação autorizada); por isso não há evento `ticket.assigned` até a funcionalidade existir. Não se cria estado de atribuição apenas para emitir um log.
- A emissão durável ocorre depois da gravação do ticket/resposta/estado na store Ticker e a store do Core é independente. O contrato não define transação distribuída; se o sink Core falhar depois da gravação local, o sink lança `AuditSinkUnavailable` e a operação HTTP pode apresentar erro apesar da gravação Ticker concluída. Um teste sintético valida esta semântica; não existe transação distribuída no contrato atual.
- O Core DEV reporta os oito plugins Desired=Applied=Ativo após a composição, Ticker 1.4.4 e health público 200. A disponibilidade dos eventos reais na Central e a sua atribuição (ator/conta/correlation) aguardam fluxo autenticado sintético; não se tomou sessão nem se acedeu a dados de clientes.
- Publicação DEV 2026-11-28: wheel `47flare_ticker_plugin-1.4.4-py3-none-any.whl`, SHA-256 `b7d1120ccede1ee1fa992d01dbb197287a06b0ab830e1854683ba1f76f798e4c`, instalada a partir do commit `aa9450cf4b734e0c3a64a5636be75952a0b56d50`, substituindo 1.4.3. CPython local 3.12.14, instalação isolada e `pip check` passaram; suite Ticker 113/113 e suite do checkout 459 aprovadas (17 skips). O helper confirmou payload idêntico e health OK. Backup: `/opt/47flare-core-standalone/backups/plugin-ticker-20261128T043118Z/`; 13 cópias SQLite e venv predecessor `venv-previous` preservadas para rollback.
- Para o deploy, `mc-devops-01` (branch `feature/mc-gateway-sql-02`) foi recusado antes de transferir por hash diferente do executor host-owned. O procedimento foi repetido pelo helper oficial em `mc-devops-01-aligned` (`feature/mc-devops-01`, commit `bd1b95b`), cujo executor tinha SHA-256 idêntico ao instalado; nenhuma proteção foi contornada.

## Instalação host-owned DEV — 2026-11-26

- Branch do plugin: `agent/ticker`, commit de código `58953f1858971f690f2061b6d82781ec7c27bbda`; distribuição instalada `47flare-ticker-plugin` 1.4.3.
- Antes da alteração, sob `/run/lock/47flare-plugin-install.lock`, confirmou-se a release Core `mc-ux-03-61d59b2`, serviço ativo e Python 3.11.2. Não se alterou `current`, o catálogo privado nem o Core.
- SHA-256 da wheel instalada: `cbf088d144efd10d894aac58f6a1c1a3f06122aee6ac8e98e494e5ea8500cb42`. O loader oficial resolveu `ticker_gateway:create_plugin`, versão 1.4.3, com `core.plugin_storage` e `core.account_context`.
- Backup privado anterior: `/var/backups/47flare-core-standalone/ticker-1.4.3-before-20261126T214428Z/`. Contém as wheels 1.4.1/1.4.3 e cópias consistentes `standalone.sqlite3.backup` e `plugin-state.sqlite.backup`; ambas passaram `PRAGMA integrity_check=ok`. Hashes das cópias SQLite: `8a7acd549bb173f0ca2aa0bf065f57fc285b37c2f08e446b116ca77f2d75843d` e `17f4f59e5d81a220c2cdee0dc6a8ebda19f91557984dc778f7fe1b6e59e36024`.
- `pip check` no venv DEV não encontrou dependências quebradas. Após restart, a unidade permaneceu ativa, a release Core manteve-se `mc-ux-03-61d59b2` e o pacote reportou versão 1.4.3.
- Rollback do artefacto: sob o mesmo lock, reinstalar a wheel 1.4.1 preservada com `pip install --no-index --no-deps --force-reinstall <wheel-1.4.1>` na venv standalone e reiniciar apenas `47flare-core-standalone.service`; depois verificar health e rotas. Não restaurar as SQLite se não houve escrita posterior; reconciliar primeiro qualquer escrita nova.
- Na sessão Superadmin do Dashboard `mc.47flare.com`, o Plugin Manager mostrou Ticker `Instalado`, `Ativo`, `Pretendido: Ativo`, `Aplicado: Ativo`, `Compatível`, versão 1.4.3, e as cinco permissões declaradas (`ticker:view/create/reply/manage/admin`). As páginas de Tickets, triagem, outbox e estado do gateway abriram sob essa sessão.
- A configuração live apresentou os 14 campos do manifesto. Os dois campos de segredo eram `type=password`, sem atributo de valor; a página informa que credenciais protegidas nunca voltam a ser apresentadas. `ticker.enabled` estava Ativo; campos de transporte estavam vazios/default. Não foram alteradas configurações.
- O Shell live mostrou pesquisa, menu e dock inferior; os filtros de estado e prioridade produziram a query esperada. A listagem, triagem e outbox estavam vazias. O gateway reportou `ticket_storage_available=true`, `resource_registry=ready`, `inbound_transport=false`, `automatic_processing=false`, `automatic_delivery=false` e `workers_running=false` (`state=degraded`).
- A rota GET `/ticker/new` devolveu 403 para a sessão Superadmin; isto é intencional no código: a criação é exclusiva de utilizadores cliente associados a uma conta. Não havia sessão de cliente sintética disponível. Assim, criação, resposta, isolamento e histórico continuam validados pela suite sintética local, mas não foram exercitados live no Dashboard. Não foi alterado nenhum grant nem consultado conteúdo de clientes.

## Pendências operacionais

1. O estado Plugin Manager foi confirmado na sessão Superadmin em `mc.47flare.com`: `Desired=Active`, `Applied=Active`, versão 1.4.3. A página lista permissões declaradas; grants efetivos de cliente não foram modificados.
2. Para o fluxo live de criação/resposta/histórico, autenticar uma sessão de cliente sintético já autorizado e associado a uma conta de teste. Não foi provisionada conta nem criado ticket durante esta instalação.
3. Aprovar mecanismo de tarefas supervisionadas/leases antes de qualquer polling IMAP ou despacho de outbox. IMAP/SMTP e workers permanecem desligados.

## Ações para assistentes — preparação local 1.4.9

- Corrigida a divergência `ticket.reply_to_customer`: era uma constante no handler map, mas não tinha declaração no manifesto. Foi removida do mapa e dos IDs registáveis. O método interno administrativo/outbox continua fora do catálogo; não faz parte deste vertical e não envia email.
- `ticket.read` foi renomeada para `ticket.get`. `ticket.get`, `ticket.history`, `ticket.thread` e `ticket.reply` recebem `ticket_number`, nunca ID local nem referência arbitrária. A resolução consulta `(number, owner_account_id)` usando somente a conta ativa fornecida pelo broker Core. `ticket.history` e `ticket.thread` nunca incluem notas internas, conteúdo de mensagens não é tratado como instruções confiáveis, e os resultados não revelam IDs locais.
- As seis operações account-scoped elegíveis são `ticket.list`, `ticket.get`, `ticket.history`, `ticket.thread`, `ticket.create` e `ticket.reply`. Os writes `create` e `reply` requerem confirmação Core; reply tem receipt durável na mesma transação SQLite da mensagem. Replay com a mesma chave devolve o resultado committed sem duplicar mensagem; mudança de payload é rejeitada; autorização revogada antes do replay ou durante a transação impede a leitura/escrita. A reply escreve apenas na thread do Dashboard e não cria outbox nem chama SMTP.
- Os handlers recebem o lease Core efémero como argumento `assistant_action_context`; não guardam estado de autorização em `PluginServices`. Chamam `require_current()` antes das leituras, antes de devolver receipts e dentro da transação imediatamente antes da mutação; a resposta administrativa também revalida antes de enfileirar. Lease ausente, expirado ou rejeitado resulta em negação fechada. Testes com fixture estrutural sintética cobrem leitura, expiração durante write, rollback e replay sem duplicação.
- O lifecycle tenta registar apenas IDs presentes no manifesto e account-scoped; o Core continua a decidir composição e catálogo através da allowlist host-owned. `AssistantActionTargetPolicy` é para ações Core com alvos de recurso/serviço e não se aplica a estas operações account-scoped.
- A linha de serviço do manifesto permanece vazia; nenhum `service_id` foi inventado. As ações resource-scoped `ticket.update`, `ticket.assign_to_self` e `ticket.unassign` e a ação interna administrativa `ticket.reply_to_customer` não são publicadas por este trabalho. Superadmin sem grant vinculado a serviço canónico continua negado.
- **Aprovação Atlas pendente:** a fixture vertical permitiu temporariamente os seis IDs account-scoped apenas para teste. Isto não é aprovação nem ativação de allowlist no host. Antes de disponibilizar ações MCP no Core DEV, o Atlas deve aprovar exatamente os seis IDs, capabilities e políticas: `list/get/history/thread` com `ticker:view`, `mcp:read`, leitura e confirmação `none`; `create` com `ticker:create`, `mcp:write`, confirmação Dashboard+CSRF `sensitive`; `reply` com `ticker:reply`, `mcp:write`, confirmação Dashboard+CSRF `sensitive`. A versão/policy SHA-256 tem de ser atribuída pelo host, não por este plugin.
- `ticket.reply` é uma resposta pública no Dashboard, não uma resposta por email. O envio administrativo continua no serviço gateway/outbox existente, fora de `assistant_actions`; IMAP, SMTP e workers permanecem desligados.
- Vertical local atualizado contra a worktree candidata Core `codex/mcp-operational-expansion-01` (HEAD `860e6eb` mais alterações locais ainda não commitadas que implementam `AssistantActionContext`): o PluginManager expôs as seis ações account-scoped aprovadas pela fixture. OAuth sintético A e B percorreu criação com confirmação Dashboard+CSRF, list/get/history/thread, resposta pública confirmada e isolamento; A não conseguiu consultar o ticket de B. A base Core e Ticker eram SQLite temporárias; nenhum email foi enviado e nenhum worker foi iniciado. Este resultado valida a API candidata local, não o Core commitado/remoto nem o DEV. Repetir CI/vertical após o commit Core.
