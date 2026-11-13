# Ticker — requisitos para integração Atlas

**Estado:** alinhamento com os contratos públicos Atlas validado localmente; integração operacional real no DEV ainda não validada.
**Branch:** `agent/ticker`
**Commit inicial da auditoria:** `ab18f91d1bd9b422b5382c3a10b7b22f6defe9ae`; implementação atual continuada nos commits posteriores da mesma branch.
**Contrato consultado nesta revisão:** Core Plugin Contract v1.0 / API `1.1.0`, `feature/atlas-resource-registry` no commit solicitado `b4f8953`; Resource Registry v1 e Configuration v1 conforme `docs/core/PLUGIN_AGENT_START_HERE.md`, `PLUGIN_RESOURCE_DISCOVERY.md` e `PLUGIN_CONFIGURATION_V1.md`. A worktree Ticker e os seus commits foram preservados.

## Resumo da auditoria e estado

O checkout contém dois níveis que não devem ser confundidos:

- O módulo legado do Dashboard está em `support.py`, `email_manager.py` e nas rotas/templates antigas. Está acoplado à aplicação, identidade/sessão, SQLite e configuração do host. A lógica pode servir de referência, mas não pode ser importada como runtime do plugin.
- `ticker_gateway/` é o package independente em evolução. Inclui parser MIME limitado, modelos/serviços de gateway, portas tipadas, idempotência, fila/reconciliação, auditoria e fixtures de migrations sintéticas. A distribuição e o carregamento lazy têm validações laboratoriais documentadas.

| Classe | Componentes | Decisão |
|---|---|---|
| A — reutilizável diretamente | parser MIME limitado e sanitização textual; modelos e contratos independentes; algoritmo de chave de origem baseado em mailbox/UIDVALIDITY/UID; reserva/idempotência e estados explícitos de submissão; fixtures sintéticas de esquema e testes concorrentes | Manter dentro de `ticker_gateway`, rever com testes a cada adaptação; nenhum destes elementos constitui transporte real ou autorização. |
| B — reutilizável após adaptação | regras históricas de número público `47FL-…`, threading por `Message-ID`/`In-Reply-To`/`References`, deduplicação, cursores IMAP, triagem e reconciliação; lógica de tickets/mensagens/notas/estados em `support.py`; templates e interação no Dashboard | Recuperar regras e casos de teste, reimplementar contra portas do plugin e identidade/contexto fornecidos pelo Core. Validar transações, isolamento, mensagens públicas versus notas e autorização no momento da operação. |
| C — obsoleto/incompatível | inicialização Flask/BO, autenticação/sessão, autorização, configuração e segredos legacy; rotas ligadas diretamente ao Dashboard; SQL/tabelas partilhadas do módulo Support; execução automática não supervisionada | Não transportar para o plugin. Substituir por lifecycle/PluginContext e portas aprovadas pelo host. |

Na auditoria inicial G41, o package ainda não fornecia UI, store de tickets nem transportes. A continuação implementou domínio, UI, store SQLite plugin-owned, adapters IMAP/SMTP, outbox, triagem e templates. Estes componentes continuam validados apenas por testes sintéticos; não comprovam integração com o Dashboard ou transporte real.

## Lacunas genéricas do Core

### 1. Configuração declarativa e segredos

**Disponível no contrato consultado:** Configuration v1 valida `configuration_schema`, gera a UI do Core e fornece uma vista scoped em `context.settings`. O manifesto Ticker declara os campos IMAP/SMTP e segredos opcionais; o plugin usa apenas `get()` e `get_secret()`. Os adapters ficam inertes até uma chamada explícita e não existe ligação no lifecycle.

**Limite operacional:** a configuração não ativa fontes, grants, polling ou envio. Esta etapa valida a leitura pela interface oficial com doubles sintéticos; não valida a composição publicada nem qualquer servidor de email.

### 2. Persistência isolada por plugin

**Falta:** `StoragePort` genérica não está disponível no contrato atual. O Core não deve armazenar conteúdo de tickets, e o Ticker não pode abrir ou alterar a SQLite interna do Core nem reutilizar tabelas de Support/Maily.

**Interface proposta:** porta genérica aprovada pelo host, isolada por plugin e com lifecycle/migrações versionadas, transações e locking/constraints duráveis; limites de tamanho/retensão e backup explícitos. Até aprovação, qualquer adapter SQLite do Ticker deve ser dedicado, configurado pelo host e sem acesso à base do Core; nunca ativar migrations de laboratório automaticamente.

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

## Dependências para coordenação Atlas

Pedir ao Atlas o resolver público da associação ativa do próprio plugin por conta para registar recursos no Resource Registry; manter pendentes a porta de armazenamento isolado e lifecycle de workers. O serviço comum de email/templates continua indisponível, por isso o Ticker conserva os seus adapters SMTP/IMAP e templates locais.

## Atualização desta implementação

- Em `feature/atlas-resource-registry` no commit `b4f8953`, o catálogo público espera a distribuição `47flare-ticker-plugin`, entry point `ticker = ticker_gateway:create_plugin`, manifesto em `ticker_gateway/manifest.json`, módulo `ticker_gateway` e `port_keys=("ticker",)`. O package e o entry point foram alinhados; o wheel passou pelo loader oficial verificado por RECORD e pelo lifecycle do Core numa composição sintética local.
- O Plugin Manager exige que todos os itens `navigation` declarados no manifesto sejam registados no lifecycle. O Ticker regista Tickets, Gateway, Triagem e Outbox e declara primeiro as permissões de rota usadas. A composição b4 validou o estado `enabled`, health 200 e a página de configuração com os 14 campos; os dois segredos são inputs password e os valores não são devolvidos na página.
- O catálogo b4 aprova apenas `port_keys=("ticker",)`, enquanto a implementação de tickets precisa das portas `ticker.ticket_repository` e `ticker.account_context` (e, para email, `ticker.email_recipient_authorizer`). Não alargámos o catálogo nem simulámos essas portas como existentes no Core. Sem elas, as rotas são montadas e protegidas pelo Core, mas as operações de tickets devolvem indisponível; o fluxo funcional foi exercitado em composição sintética isolada que injeta repository e contexto de conta explicitamente.
- O conjunto de navegação e configuração validado é apenas local contra uma cópia de código público do Core b4; não foi feita instalação, ativação, escrita de dados nem deploy no host `core.47flare.com`. A página DEV observada exige autenticação e não foi possível comprovar a configuração publicada sem sessão.

- O contrato v1 expõe `CoreServices.secrets` e `plugin_ports` aprovadas por `PluginSource.port_keys`, mas não define a porta plugin-owned de armazenamento nem migrations/lifecycle. O Ticker espera uma porta tipada `ticker.ticket_repository` com transações, migrações e persistência de outbox/triagem. Não se aceita caminho arbitrário nem se inicializa schema durante arranque.
- O manifesto agora declara `configuration` e `configuration_schema` v1 para os campos de transporte, incluindo segredos opcionais. A leitura usa exclusivamente `context.settings.get()` e `context.settings.get_secret()`; não usa `context.config` nem `context.secrets`. Os adapters podem ser construídos sem iniciar ligações; dispatch e polling permanecem desligados.
- As rotas cliente são autorizadas com identidade e contexto de conta atual. A vista global do Superadmin necessita de resolver o contexto Core da conta de cada recurso; sem uma porta tipada aprovada `ticker.account_context(account_id)`, operações por conta falham fechadas. Não fabricar `ClientContext` a partir de IDs do browser ou da store.
- A gestão de configuração e segredos passa pelo formulário e pela vista scoped do Core. A ativação de fontes/grants e a operação dos transportes continuam sujeitas à autorização do host; o Ticker não inicia workers nem liga ao email no lifecycle.
- A outbox, tentativas, leases, estados `pending/sending/accepted/rejected/uncertain/reconciled`, triagem e decisões têm de residir no repository plugin-owned. O Core/host precisa de aprovar o lifecycle que permite ao próprio operador chamar dispatch; retry automático e workers ficam desligados. Após crash em estado `sending`, o repository converte lease expirado em `uncertain`; nunca requeue automaticamente.
- O Core/host deve fornecer verificação atual do destinatário e identidade remetente por ticket/conta antes de criar outbox e imediatamente antes de submeter SMTP (`ticker.email_recipient_authorizer`). Sem esta decisão server-side, a submissão é recusada, mesmo que um Superadmin tenha acesso ao ticket.
- O Resource Registry v1 está disponível como `context.resources`, mas `register()` exige `service_id` da associação ativa do serviço à conta. O catálogo b4 não aprova resolver público nem porta de recursos para Ticker, e os contratos consultados não expõem a resolução necessária para obter esse ID no lifecycle. O Ticker não declara ainda `resource_registry` nem inventa esse ID, não lê bases internas e não regista referências incompletas; é necessária uma API pública que resolva a associação ativa do próprio plugin para o contexto autorizado.
- O plugin agora tem rotas próprias para tickets, mas a declaração de capacidades não cria grants. A composição e a política de grants precisam de permitir `ticker:view/create/reply/manage/admin`; o Core deve revalidar cada pedido e resolver contexto da conta. O worker continua desativado: falta o contrato de tarefas supervisionadas.
- As respostas públicas são gravadas numa outbox durável; a submissão SMTP só ocorre por dispatch explícito, após autorização atual do destinatário. Não há despacho automático, retry automático ou worker. A recuperação de submissões ambíguas exige reconciliação manual com evidência e nunca reenvia automaticamente.
- As novas funções têm validação sintética local e a composição do wheel no Plugin Manager público b4. Não houve integração autenticada no Core DEV nem operação real de IMAP/SMTP.

## Trabalho independente já executado

- Domínio de tickets, store SQLite isolada com outbox/triagem/cursor, reservas e estados duráveis, templates de email, UI cliente/admin, UI de triagem/outbox, adapters IMAP/SMTP TLS e testes concorrentes/recuperação.
- Nenhum transporte real ou worker foi iniciado; configuração ausente mantém as capacidades inertes. O package não importa o Core internamente.
- A integração não pode montar a store na composição Core v1 até o host aprovar e injetar a porta tipada `ticker.ticket_repository`.

## Decisões Atlas solicitadas

1. Aprovar contrato para `ticket_repository` plugin-owned, lifecycle de schema/migrations/backup e transações que incluem ticket, origem inbound, triagem e outbox.
2. Aprovar resolver de contexto de conta para operações globais de Superadmin (consulta, triagem, dispatch e reconciliação), revalidado para cada recurso.
3. Expor pelo contrato público uma forma segura de resolver o ID da associação ativa do serviço do plugin por conta, necessária para `context.resources.register()` sem acesso à base interna.
4. Aprovar mecanismo de tarefas supervisionadas/leases para polling IMAP e despacho de outbox. O Ticker mantém workers automáticos desligados até então.
5. Definir como grants individuais do Core disponibilizam `ticker:view/create/reply/manage/admin` sem tratar a declaração no manifesto como concessão.
