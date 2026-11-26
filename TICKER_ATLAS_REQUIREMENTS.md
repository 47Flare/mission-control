# Ticker — requisitos para integração Atlas

**Estado:** alinhamento com os contratos públicos Atlas validado localmente; integração operacional real no DEV ainda não validada.
**Branch:** `agent/ticker`
**Commit inicial da auditoria:** `ab18f91d1bd9b422b5382c3a10b7b22f6defe9ae`; implementação atual continuada nos commits posteriores da mesma branch.
**Contratos consultados:** Core Plugin Contract v1.0 / API `1.1.0`, Resource Registry v1, Configuration v1 e Generic Plugin Host Capabilities v1 em `feature/atlas-generic-plugin-host-capabilities`, commit `59f77b64ebc822129f52534307232389a0e620a1`. O documento Atlas diz que as host capabilities ainda não estão publicadas no DEV. A worktree Ticker e os seus commits foram preservados.

## Resumo da auditoria e estado

O checkout contém dois níveis que não devem ser confundidos:

- O módulo legado do Dashboard está em `support.py`, `email_manager.py` e nas rotas/templates antigas. Está acoplado à aplicação, identidade/sessão, SQLite e configuração do host. A lógica pode servir de referência, mas não pode ser importada como runtime do plugin.
- `ticker_gateway/` é o package independente em evolução. Inclui parser MIME limitado, modelos/serviços de gateway, portas tipadas, idempotência, fila/reconciliação, auditoria e fixtures de migrations sintéticas. A distribuição e o carregamento lazy têm validações laboratoriais documentadas.

| Classe | Componentes | Decisão |
|---|---|---|
| A — reutilizável diretamente | parser MIME limitado e sanitização textual; modelos e contratos independentes; algoritmo de chave de origem baseado em mailbox/UIDVALIDITY/UID; reserva/idempotência e estados explícitos de submissão; fixtures sintéticas de esquema e testes concorrentes | Manter dentro de `ticker_gateway`, rever com testes a cada adaptação; nenhum destes elementos constitui transporte real ou autorização. |
| B — reutilizável após adaptação | regras históricas de número público `47FL-…`, threading por `Message-ID`/`In-Reply-To`/`References`, deduplicação, cursores IMAP, triagem e reconciliação; lógica de tickets/mensagens/notas/estados em `support.py`; templates e interação no Dashboard | Recuperar regras e casos de teste, reimplementar contra portas do plugin e identidade/contexto fornecidos pelo Core. Validar transações, isolamento, mensagens públicas versus notas e autorização no momento da operação. |
| C — obsoleto/incompatível | inicialização Flask/BO, autenticação/sessão, autorização, configuração e segredos legacy; rotas ligadas diretamente ao Dashboard; SQL/tabelas partilhadas do módulo Support; execução automática não supervisionada | Não transportar para o plugin. Substituir por lifecycle/PluginContext e portas aprovadas pelo host. |

Na auditoria inicial G41, o package ainda não fornecia UI, store de tickets nem transportes. A continuação implementou domínio, UI, migrations SQLite plugin-owned, adapters IMAP/SMTP, outbox, triagem e templates. Esta missão valida localmente a composição contra os contratos host capabilities, mas não comprova instalação no CT DEV ou transporte real.

## Lacunas genéricas do Core

### 1. Configuração declarativa e segredos

**Disponível no contrato consultado:** Configuration v1 valida `configuration_schema`, gera a UI do Core e fornece uma vista scoped em `context.settings`. O manifesto Ticker declara os 14 campos IMAP/SMTP e segredos opcionais; o plugin usa apenas `get()` e `get_secret()`. A composição local testou guardar e recuperar valores sintéticos; configuração de host e transportes reais permanecem inativos.

**Limite operacional:** a configuração não ativa fontes, grants, polling ou envio. A branch Atlas consultada declara a extensão de host não publicada no DEV; o round-trip foi validado apenas no Core sintético.

### 2. Persistência isolada por plugin

**Disponível na branch Atlas:** `core.plugin_storage` entrega ao Ticker apenas a sua SQLite privada. O Core não armazena conteúdo de tickets, e o Ticker não abre bases internas do Core nem reutiliza tabelas de outros plugins. A extensão ainda não está publicada no DEV.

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

O checkout Atlas `59f77b6` declara as capacidades ainda não publicadas no DEV. Para completar a instalação no CT 47000, o host deve:

1. Publicar no DEV a revisão Atlas que contém `PLUGIN_HOST_CAPABILITIES_V1.md`.
2. No catálogo host-owned do plugin Ticker, aprovar `core.plugin_storage` e `core.account_context`, e aprovar `resource_read_types=("ticket",)` para que consultas autorizadas do Registry sejam disponibilizadas ao Ticker.
3. Associar um serviço Ticker ativo às contas sintéticas de teste (o plugin só consulta a sua própria associação; não provisiona serviços).
4. Instalar o wheel 1.4.3 e ativar o plugin pelo Plugin Manager oficial, com grants sintéticos explícitos para os testes Dashboard.
5. Disponibilizar uma conta/tenant sintético e janela de teste no DEV; executar o fluxo e validar persistência/reinício antes de qualquer integração com caixas reais.

O contrato de workers supervisionados continua indisponível. Manter IMAP/SMTP e workers desligados. O Ticker conserva adapters e templates locais, sem dependência de Maily ou Stalwart.

## Atualização desta implementação

- A distribuição `47flare-ticker-plugin` 1.4.3 mantém compatibilidade com Python `>=3.11`; inclui registo explícito de permissões, integração das páginas com o Shell do Dashboard e triagem avançada apenas para operadores autorizados.
- A interface Ticker consome o partial `_nav.html` e o catálogo autorizado `dashboard_shell_tools` do Dashboard Shell Core. A navegação global expõe apenas Tickets; gateway, triagem e outbox ficam em “Administração avançada” na interface de tickets, com autorização `ticker:manage` preservada.
- A triagem é uma ferramenta exclusivamente administrativa para mensagens recebidas sem associação segura. O Superadmin pode pesquisar tickets candidatos e associar, rejeitar ou arquivar. O código e as ações de fila estão implementados, mas a ingestão IMAP e workers automáticos permanecem desligados; portanto, não é apresentada como funcionalidade de atendimento comercial ativa.
- Limite de contrato visual: o SDK não fornece atualmente uma API pública de layout/template para plugins. A composição usa o partial do Shell do host e o contexto autorizado existente; uma API pública de composição de layout permitiria eliminar a dependência do nome do template interno.
- Build local de 2026-11-26: wheel `47flare_ticker_plugin-1.4.3-py3-none-any.whl`, CPython 3.11.9, `pip check` limpo, loader Atlas local aprovado; composição sintética do Shell devolveu `/ticker/` e `/ticker/triage` com 200, dock e pesquisa presentes e transportes IMAP/SMTP inativos. SHA-256: `cbf088d144efd10d894aac58f6a1c1a3f06122aee6ac8e98e494e5ea8500cb42`.
- Sonda DEV read-only de 2026-11-26: `https://47flare.com/dashboard/` e `https://core.47flare.com/core/health` responderam 200; `/ticker/` e `/dashboard/admin/plugins` no Core responderam 401 sem sessão. Não foi possível validar a UI autenticada nem executar instalação/ativação. Nenhuma escrita foi feita no host. A reversão do artefacto é reinstalar a wheel anterior 1.4.1; esta mudança não altera esquema nem dados.
- O catálogo base mantém a distribuição `47flare-ticker-plugin`, entry point `ticker = ticker_gateway:create_plugin`, manifesto em `ticker_gateway/manifest.json`, módulo `ticker_gateway` e `port_keys=("ticker",)`. O contrato host capabilities requer aprovação host-side adicional para `core.plugin_storage` e `core.account_context`; o manifesto não os autoaprova.
- O Ticker usa o handle isolado fornecido em `core.plugin_storage`, com migrations versionadas e transacionais, e o resolver oficial `core.account_context`. Falta storage implica ausência de operações ticket (sem fallback para caminho local). O Resource Registry é utilizado através de `context.resources.own_services(...)`; o manifesto declara tipo `ticket` com metadados limitados a número/status/prioridade.
- O Plugin Manager exige correspondência entre navegação declarada e registada. O Ticker regista Tickets como entrada global; Gateway, Triagem e Outbox são destinos internos avançados, acessíveis apenas através da interface Superadmin.
- O documento Atlas `PLUGIN_HOST_CAPABILITIES_V1.md` marca as novas capacidades como implementadas/testadas na branch, mas **não publicadas no DEV**. Não foi feita instalação, escrita de dados nem deploy no host `core.47flare.com`; por isso, o fluxo do Dashboard e a persistência após reinício não estão verificados operacionalmente no CT.
- Sonda pública read-only em 2026-11-13: `https://core.47flare.com/core/health` respondeu 200 (`{"status":"ok"}`); `/ticker/` e `/admin/ticker/status` responderam 404 (rotas do Ticker não montadas); `/dashboard/admin/plugins/ticker/settings` e o índice de plugins responderam 401 sem autenticação. Não foram usadas credenciais nem efetuadas escritas.

- O contrato Atlas `PLUGIN_HOST_CAPABILITIES_V1.md` (commit `59f77b64ebc822129f52534307232389a0e620a1`) está integrado: o Ticker utiliza `core.plugin_storage` como handle plugin-scoped, `core.account_context` para ações Superadmin por conta e `context.resources.own_services(...)` para obter associações próprias. As tabelas de domínio migram com versão dentro de transação `IMMEDIATE`; ativação sem a capacidade de storage não usa fallback local.
- O manifesto agora declara `configuration` e `configuration_schema` v1 para os campos de transporte, incluindo segredos opcionais. A leitura usa exclusivamente `context.settings.get()` e `context.settings.get_secret()`; não usa `context.config` nem `context.secrets`. Os adapters podem ser construídos sem iniciar ligações; dispatch e polling permanecem desligados.
- As rotas cliente são autorizadas com identidade e contexto de conta atual. A vista Superadmin resolve o contexto de cada conta através de `core.account_context`; falha fechada para conta inativa, falta de grant ou erro do host. O ID do browser é apenas entrada não confiável para o resolver Core, nunca origem de um `ClientContext` fabricado pelo plugin.
- A gestão de configuração e segredos passa pelo formulário e pela vista scoped do Core. A ativação de fontes/grants e a operação dos transportes continuam sujeitas à autorização do host; o Ticker não inicia workers nem liga ao email no lifecycle.
- A outbox, tentativas, leases, estados `pending/sending/accepted/rejected/uncertain/reconciled`, triagem e decisões têm de residir no repository plugin-owned. O Core/host precisa de aprovar o lifecycle que permite ao próprio operador chamar dispatch; retry automático e workers ficam desligados. Após crash em estado `sending`, o repository converte lease expirado em `uncertain`; nunca requeue automaticamente.
- O Core/host deve fornecer verificação atual do destinatário e identidade remetente por ticket/conta antes de criar outbox e imediatamente antes de submeter SMTP (`ticker.email_recipient_authorizer`). Sem esta decisão server-side, a submissão é recusada, mesmo que um Superadmin tenha acesso ao ticket.
- O Resource Registry v1 é integrado via `context.resources.own_services(...)`. O Ticker obtém o `service_id` associado ao próprio plugin, declara tipo `ticket` e regista só a referência opaca e metadados allowlisted (número público, estado e prioridade). A store privada mantém o conteúdo/histórico. Sem associação válida, o registo falha de forma controlada e não inventa IDs.
- O plugin agora tem rotas próprias para tickets, mas a declaração de capacidades não cria grants. A composição e a política de grants precisam de permitir `ticker:view/create/reply/manage/admin`; o Core deve revalidar cada pedido e resolver contexto da conta. O worker continua desativado: falta o contrato de tarefas supervisionadas.
- As respostas públicas são gravadas numa outbox durável; a submissão SMTP só ocorre por dispatch explícito, após autorização atual do destinatário. Não há despacho automático, retry automático ou worker. A recuperação de submissões ambíguas exige reconciliação manual com evidência e nunca reenvia automaticamente.
- O contrato host capabilities está validado por composição sintética local contra o checkout `59f77b6`; não houve integração autenticada no Core DEV nem operação real de IMAP/SMTP. A documentação Atlas indica que as novas capacidades ainda não foram publicadas no DEV.

## Trabalho independente já executado

- Domínio de tickets, store SQLite isolada com outbox/triagem/cursor, reservas e estados duráveis, templates de email, UI cliente/admin, UI de triagem/outbox, adapters IMAP/SMTP TLS e testes concorrentes/recuperação.
- Nenhum transporte real ou worker foi iniciado; configuração ausente mantém as capacidades inertes. O package não importa o Core internamente.
- A integração operacional depende de o host publicar e allowlistar `core.plugin_storage` e `core.account_context` para Ticker no CT 47000. Até então, a composição publicada b4 sem essas capacidades não pode servir operações de ticket.

## Decisões Atlas solicitadas

1. Publicar no CT 47000 e allowlistar para Ticker `core.plugin_storage` e `core.account_context`, conforme `PLUGIN_HOST_CAPABILITIES_V1.md`.
2. Aprovar mecanismo de tarefas supervisionadas/leases para polling IMAP e despacho da outbox. O Ticker mantém workers automáticos desligados até então.
3. Confirmar os grants individuais disponibilizados no Core para `ticker:view/create/reply/manage/admin`; declarar permissões não concede grants.
