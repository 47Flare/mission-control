# Mapa de dependências e inicialização (G30-I)

Estado de referência G30: `7ab100d026b4a6576bb443a9a97c5f41b5a67d53`. Atualização G33-I: a composição laboratorial `core.dashboard_lab` monta o blueprint Support pelo Plugin Manager, adaptando a sessão/autorização existentes; não substitui o bootstrap publicado.

## Grafo funcional observado

| Área | Dependências principais | Entrada/rotas | Inicialização e efeitos |
|---|---|---|---|
| Bootstrap legado | `auth.py` → clients, hosting, activity, databases, email_manager, settings, servers, php_manager, resources, domain_manager, file_manager, support | `auth.py` cria Flask e regista blueprints | Continua o bootstrap predefinido/publicado conhecido. Importa OAuth/configuração local e chama várias `initialise()`/migrações SQLite; contém autorização global, navegação, sessões e monitorização. |
| Composição Dashboard modular (laboratório) | `core.dashboard_lab` → Core factory/manager + adapters para `clients.py` e `support.py` | `legacy-support` regista `support.bp` por `PluginContext`; Core guard aplica política e CSRF | Só selecionada pelo runner via `FLAREBO_BOOTSTRAP=modular`; não importa `auth.py`, não inicializa schema e migra apenas Support/Tickets. |
| Identidade e permissões | `clients.py` | Rotas Core/clientes | Possui utilizadores, memberships, permissões, delegações e auditoria; é a dependência transversal mais central. |
| Infraestrutura | hosting → clients; servers → clients, hosting; databases → clients, hosting, servers; PHP/resources/domains → clients, hosting | blueprints registados por `auth.py` | Inicializadores próprios de SQLite; rotas de monitorização/servidores podem executar operações externas quando chamadas. |
| Maily/Settings | email_manager → clients; settings → clients, email_manager | ambos registados pelo bootstrap legado | Settings cria tabela aditiva de auditoria; ações Stalwart têm travas. O acoplamento Settings→Email impede a separação atual. |
| Support | support → clients | tickets e notificações registados pelo legado | Possui autorização específica de tickets além dos controlos de clients; requer adapter para serviço central de autorização sem perder semântica de tickets. |
| Filer | file_manager → clients, hosting, file_service, file_transport, file_paths | endpoints registados pelo legado | Serviço de leitura depende de contexto autorizado; adaptadores operacionais permanecem desligados. Runtime do agente é separado e opt-in. |
| SQL-Eler | database_read_service → sql_read_adapter; lab_database_routes → serviço/adaptador | factory de blueprint laboratorial, sem registo automático | Autorizações injetadas; provider e adaptadores MariaDB não pertencem ao caminho sintético Core. |
| Ticker | pacote `ticker_gateway` e portas tipadas | sem blueprint Flask/worker ligado | Orquestração transport-neutral; processamento e entrega automáticos falsos por omissão. |
| Monitoring | rotas e funções embutidas em `auth.py`, mais `servers.py` | endpoints legados | Há caminhos com SSH/subprocesso/rede; manter fora do import e lifecycle do Core novo. |

## Plugins G30 (commits revistos na G31)

| Plugin | Entry point observado | Fronteira atual |
|---|---|---|
| Filer | `filer_plugin.register(registry, core_api, config)` | PluginRegistry e File API próprios, writes de registo diretos; ainda não `CorePlugin`. |
| Maily | `maily.register(app, plugin, core_services, ...)` | Regista diretamente Flask/extensions e tem fallback `legacy_core_services`; ainda não `CorePlugin`. |
| SQL-Eler | `plugins.sql_eler.load_plugin(core_api, config, ...)` | Factory sem registo automático; Core API próprio e factory de rotas laboratorial separada. |
| Ticker | `TickerPlugin(...)` | Serviço sem routes/lifecycle de host; adapters Core/Support/Maily são injetados no construtor. |

Os detalhes de permissões, versões e requisitos de adaptação estão em [G31_COMPATIBILITY.md](G31_COMPATIBILITY.md). Nenhum desses commits foi carregado pelo novo Manager na G31.

## Fronteiras e riscos confirmados

- **Confirmado:** `auth.py` é composição e domínio ao mesmo tempo: cria app, sessões/OAuth, navegação, filtros, permissões, registo de rotas e inicialização de tabelas.
- **Confirmado:** `clients.py` é o principal dono atual de identidade, contexto de conta, módulos e delegações. Core v1 deve ser a única autoridade para novos plugins; um adapter legado deve delegar em `clients.py` durante migração.
- **Confirmado:** `support.py` mantém verificações específicas de tickets; não devem ser removidas até existir teste de equivalência e revisão de autorização.
- **Confirmado:** inicializadores SQLite estão distribuídos pelos módulos. `migrations/current_*.sql` são referências de esquema, não um runner transacional versionado.
- **Confirmado:** os blueprints SQL/Filer laboratoriais são opt-in; Ticker não tem registo Flask na base observada.
- **Risco a resolver em fases futuras:** ordem e atomicidade dos inicializadores no bootstrap legado; `settings.py` acoplado a Email; filtros/menus e CSP de endpoints embutidos em `auth.py`.

## Semântica de evidência

“Confirmado” significa observado por leitura estática da base identificada. Não foi afirmado comportamento em serviços operacionais nem equivalência funcional completa dos módulos.

## Resultado de desacoplamento G33-I

- **Confirmado:** cada `PluginSource` recebe allowlist de `plugin_ports`; bundles mapping são cópias imutáveis. O contrato não protege contra código malicioso no mesmo processo.
- **Confirmado:** registo de rotas/políticas antecede `initialize`; a factory falha sem devolver app parcial em falha de montagem/inicialização. Flask não oferece rollback geral.
- **Confirmado:** política pode ser por endpoint/método; rota sem política é fatal; CSRF mutável é validado antes da autorização.
- **Laboratório demonstrado:** Support/Tickets é montado numa app Core separada, reutiliza sessão e políticas atuais e não duplica método/endpoint.
- **Ainda legado:** OAuth, clientes, alojamentos, administração de permissões/delegações, restantes módulos e inicializadores continuam no bootstrap `auth.py`.
