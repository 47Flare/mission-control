# Mapa de dependências e inicialização (G30-I)

## Atualização G40-I — packages opcionais e fronteiras de manutenção

Base G39: `51fe8716f1a126f834a7ab76c80a7191233b8a97`. Trabalho G40 na branch `integration/g40-independent-modules`; ver `G40-I-REPORT.md`, `G40-DEPENDENCY-INVENTORY.json` e `G40-integration-manifest.json`.

| Componente | Dependência e fronteira observada | Classificação | Estado G40 |
|---|---|---|---|
| Core/identidade (`clients.py`, Plugin Manager, CSRF) | Autoridade obrigatória de identidade, sessão, conta, autorização, delegações e revogações | A | Mantida central. Não é plugin opcional. |
| Filer | Package `filer_plugin` usa `PluginContext` e portas Core; facade legacy `file_manager.py` ainda importa `filer_plugin.routes`, `clients` e `hosting` | B + C/D | Package especializado pode faltar quando desativado; engine/adapter operacional continua desligado. O facade legacy ainda acopla a instalação. |
| Maily | Package `maily` usa Core; `email_manager.py` e `settings.py` são fachadas para `maily.compatibility` | B + C | Atualizável como package no Core modular; Settings continua dependente do facade Email no bootstrap legacy. Operações reais continuam protegidas. |
| SQL-Eler | `plugins.sql_eler` possui routes, service, adapters e providers internos; usa portas Core e mantém provider MariaDB próprio | B + C | Package ausente não impede Core quando não selecionado. Sem MariaDB operacional. |
| Ticker | `ticker_gateway` consome adapters Core/Maily/Support através dos contratos do package; imports diretos observados são internos ao package | B | Atualização executável 1.0.0 → 1.0.1 e rollback demonstrados sem alteração do Core. Workers/transportes não arrancam. |
| Activity | Novo `activity_plugin`; usa `ActivityReadPort` scoped e template shell partilhado `client_base.html`; o adapter Core legado consulta as tabelas SQLite atuais | B + C | Package e distribuição declarativa próprios; ausência física controlada; versão 1.0.0 → 1.0.2 e rollback demonstrados sem alteração do Core. A leitura/esquema ainda pertence ao host legado. |
| Hosting | `hosting.py` usa `clients` e publica o provider de inventário consumido por outros handlers | A + C/D | Selecionável com dependência declarada; módulo ainda não pode ser removido do código legacy sem migrar consumidores. Inventário externo só quando uma rota o invoca. |
| Servers | `servers.py` importa `clients` e `hosting` | A + C/D | Dependência real declarada; importa trabalho de inventário a pedido. Não é package autónomo. |
| Databases | `databases.py` importa `clients`, `hosting` e `servers` | A + C/D | Dependência de associação/schema legacy declarada; ainda não é substituível isoladamente no bootstrap legacy. |
| PHP, Resources, Domains | Handlers importam `clients` e `hosting` | A + C/D | Dependência declarada de catálogo de alojamentos; ainda residem como módulos root. |
| Files legacy | `file_manager.py` usa Core/client, hosting, file service, transporte e routes do Filer | A + C/D + E | Interface legacy selecionável, package especializado separado; o adapter operacional continua vazio/desligado. |
| Support/Tickets | `support.py` usa `clients`; Plugin Manager mantém as políticas do host | A + C | Tickets continuam no Dashboard. Ticker não é acoplado ao handler interno de Support: usa o adapter contratual. |
| `auth.py` | OAuth Google, cookie/sessão, rotas host, monitorização e composição legacy; AST mostra imports de `clients` e da composição, não das 12 blueprints | A + E | Zero imports de blueprint e zero registos diretos; permanece bootstrap legado e não é seguro remover sem migração OAuth/configuração/monitorização. |

### Leitura das classes

- **A — Core obrigatório:** autoridade, contexto ou serviço que não pode desaparecer com uma interface opcional.
- **B — Contrato público permitido:** `PluginContext`/`CoreServices`, permissões do Plugin Manager, adapters tipados ou `ActivityReadPort`.
- **C — Compatibilidade transitória:** facade, composição ou adapter necessário enquanto a implementação legacy não migra para contrato próprio.
- **D — Implementação interna entre módulos:** dependência direta entre handlers/packages que limita atualizações isoladas; nem toda relação é circular ou defeituosa, mas exige fronteira declarada ou extração posterior.
- **E — Operacional:** filesystem, subprocesso, rede, credenciais ou provider. Requer validação própria e não é coberto por uma suite sintética.

G40 retirou de `clients.py` os dois imports tardios de `databases` e `email_manager`. O host agora injeta a capacidade `47flare.client_module_resource_check`; a composição legacy importa o handler selecionado apenas quando é necessário consultar recursos. Isto remove a dependência do serviço Core sobre implementações opcionais, mas não torna os handlers distribuíveis nem elimina a ponte transitória.

O catálogo especializado continua fixo e confiável: identidade, entrypoint, nome de distribuição, caminhos do manifesto na source tree e na distribuição, módulo e capabilities permanecem sob controlo do host. Versão, compatibilidade Core e dependências são lidas do manifesto do package sem importar o código. O SQL-Eler usa a distribuição existente `47flare-database-manager`, cujo manifesto instalado está em `sql_eler/manifest.json`; esta localização foi corrigida e tem teste sintético de metadata. Filer e Maily ainda não têm `pyproject.toml` nesta base. Manifesto em falta, ilegível ou malformado omite o package opcional; o Plugin Manager mantém o estado de package explicitamente ativado mas ausente. Não existe descoberta arbitrária nem segundo registry.

Activity passou de rota root para package `activity_plugin`, com `manifest.json`, `pyproject.toml`, lifecycle, `ActivityReadPort`, template próprio e teste de ausência física. O host conserva o adapter de leitura e o esquema legacy. O template usa o shell compartilhado `client_base.html` para preservar tema/navegação; a conversão horária foi trazida para o package porque dependia implicitamente do filtro global de `auth.py`.

As provas G40 demonstram dois packages com atualizações executáveis e rollback em snapshots isolados. Não demonstram construção/instalação de wheels: `setuptools` e `wheel` não estão disponíveis na venv G9.3 e não foram instalados. Também não demonstram atualização operacional em CTs. Ver limitações e resultados no relatório G40.

Estado de referência G30: `7ab100d026b4a6576bb443a9a97c5f41b5a67d53`. G33-I montou Support/Tickets através do Plugin Manager em laboratório. G34 acrescenta `core.dashboard.create_modular_dashboard_app`, um composition root reutilizável com ativação explícita, e extrai as pontes legadas para `core.legacy_adapters`; não substitui o bootstrap publicado. G38 encaminha todos os blueprints retidos pelo composition root legado através do Plugin Manager, mas não substitui o bootstrap operacional nem torna as implementações legadas removíveis individualmente.

Atualização G36-I: contratos reutilizáveis de sessão e uma orquestração OAuth neutra de fornecedor foram acrescentados ao Core. Só a implementação sintética é exercitada; `auth.py` e o fluxo Google legado permanecem a autoridade operacional e não foram alterados.

## Grafo funcional observado

| Área | Dependências principais | Entrada/rotas | Inicialização e efeitos |
|---|---|---|---|
| Bootstrap legado (G38) | `auth.py` → `core.app.create_core_host_app`, `clients`, `legacy_dashboard_composition`; composição importa lazy os módulos legacy ativados | `auth.py` mantém rotas próprias; `mount_legacy_dashboard` regista 12 blueprints através do Plugin Manager | Todos os adapters legacy são ativados no bootstrap normal. Inicializadores correm no lifecycle; migrações de permissões/contas só correm com `FLAREBO_LAB=1`. OAuth Google, navegação, hooks globais, monitorização e rotas próprias continuam em `auth.py`. |
| Composição Dashboard modular | `core.dashboard` → Core factory/manager + catálogo lazy; caller fornece `CoreServices` | Plugins ativados explicitamente; `legacy-support` opcional via `PluginContext` | Não importa `auth.py`, não inicializa schema, não lê credenciais nem ativa plugins por omissão. O runner `FLAREBO_BOOTSTRAP=modular` continua laboratório sintético em `core.dashboard_lab`. |
| Adaptadores de compatibilidade | `core.legacy_adapters` → `clients.py` e `support.py` por chamada | Identity, Authorization, ClientContext, HostingContext e Support | Delegam na autoridade existente; `LegacyAudit` é apenas logging de laboratório, não auditoria durável. Não fornecem OAuth nem rotação de sessão/CSRF no ciclo de login. |
| Identidade e permissões | `clients.py` | Rotas Core/clientes | Possui utilizadores, memberships, permissões, delegações e auditoria; é a dependência transversal mais central. |
| Infraestrutura | hosting → clients; servers → clients, hosting; databases → clients, hosting, servers; PHP/resources/domains → clients, hosting | blueprints registados por `auth.py` | Inicializadores próprios de SQLite; rotas de monitorização/servidores podem executar operações externas quando chamadas. |
| Maily/Settings | email_manager → clients; settings → clients, email_manager | ambos registados pelo bootstrap legado | Settings cria tabela aditiva de auditoria; ações Stalwart têm travas. O acoplamento Settings→Email impede a separação atual. |
| Support | support → clients | tickets e notificações registados pelo legado | Possui autorização específica de tickets além dos controlos de clients; requer adapter para serviço central de autorização sem perder semântica de tickets. |
| Filer | file_manager → clients, hosting, file_service, file_transport, file_paths | endpoints registados pelo legado | Serviço de leitura depende de contexto autorizado; adaptadores operacionais permanecem desligados. Runtime do agente é separado e opt-in. |
| SQL-Eler | database_read_service → sql_read_adapter; lab_database_routes → serviço/adaptador | factory de blueprint laboratorial, sem registo automático | Autorizações injetadas; provider e adaptadores MariaDB não pertencem ao caminho sintético Core. |
| Ticker | pacote `ticker_gateway` e portas tipadas | sem blueprint Flask/worker ligado | Orquestração transport-neutral; processamento e entrega automáticos falsos por omissão. |
| Monitoring | rotas e funções embutidas em `auth.py`, mais `servers.py` | endpoints legados | Há caminhos com SSH/subprocesso/rede; manter fora do import e lifecycle do Core novo. |

## Consolidação G35-I

- `core.dashboard.create_modular_dashboard_app` continua a usar o catálogo estático único e lazy. O default é conjunto vazio; os testes cobrem Core sem plugins, cada plugin isolado, os quatro juntos, omissão individual, pacote opcional ausente enquanto desativado, falha isolada de loader e atualização independente de manifesto. Isto não constitui hot reload.
- O delta G34 do Maily foi incorporado seletivamente. O plugin usa handlers/serviços próprios e fachadas de compatibilidade. `maily.legacy_host` permanece apenas para o bootstrap legado; a implementação funcional `maily.plugin` não importa essa ponte. A remoção do pacote Maily do Core modular não ativado não é bloqueada por imports de `auth.py`.
- O delta G34 do Filer foi incorporado seletivamente. Rotas plugin e facade legacy partilham a factory do blueprint e preservam os endpoint names usados pela CSP de `auth.py`. A API estreita está documentada como adapter, não como registry. O `FileAccessContext` central conserva validação forte dos IDs e o ator Superadmin literal; as diferenças relativamente ao commit fonte estão registadas no manifesto G35.
- `CoreServices` oferece agora um contrato opcional `SessionLifecycleService`. `LegacySessionLifecycle` roda CSRF e invalida a sessão assinada quando chamado pelo host. Login, logout/OAuth, regras de expiração, armazenamento de sessão e revogação global ainda não foram extraídos do `auth.py`; o adapter não executa esses fluxos automaticamente.
- `IdentityService`, `AuthorizationService`, `ClientContextResolver`, `HostingContextResolver` e `DelegationService` compõem as portas reutilizáveis. Os adapters transitórios continuam a chamar `clients.py` e `support.py`, que são as autoridades atuais. Revogações são reconhecidas por revalidação das políticas/contextos atuais; não existe uma store Core paralela.
- `AuditSink` é o contrato desacoplado. `SQLiteLabAuditSink` oferece persistência append-only somente quando explicitamente criado com uma raiz laboratorial existente, limita caminhos e recusa campos sensíveis; não é ligado pela factory, não migra a SQLite real e não substitui `LegacyAudit` operacional.
- `auth.py` permanece o composition root legado e importa `clients`, `hosting`, `activity`, `databases`, `email_manager`, `settings`, `servers`, `php_manager`, `resources`, `domain_manager`, `file_manager`, `support` e a ponte `maily.legacy_host`, além de configurar OAuth e inicializadores. Nenhum novo import de plugin foi adicionado. Desacoplamento completo requer migração explícita de grupos de rotas, navegação, OAuth e inicialização, sem dupla montagem.

## Atualização G36-I — sessão, identidade e OAuth sintéticos

- `SessionLifecycleService` expõe `establish`, `rotate_csrf`, `renew`, `expire` e `invalidate`. O `LegacySessionLifecycle` continua a delegar a escrita da identidade e a renovação a callbacks opcionais do host; sem eles, falha fechada. Não inventa um formato de sessão de cliente nem altera `auth.py`.
- `core.session_lab.SyntheticSessionLifecycle` implementa identidade autenticada, validade, renovação, rotação CSRF, invalidação e revogação apenas em cookie Flask assinado e estado de processo sintético. Não é durável, distribuído nem selecionado por qualquer bootstrap.
- `core.oauth` separa configuração, provider adapter confiável, estado/nonce de uso único, resolução de identidade, ciclo de sessão e auditoria. A factory modular aceita um `oauth_flow` somente quando fornecido explicitamente e valida a interface antes de inicializar plugins. Não cria rotas OAuth, não importa Authlib, não executa rede e não lê segredos.
- O provider adapter é responsável pela troca e validação criptográfica real (assinatura, audience, issuer e nonce). Os testes usam apenas provider falso e identidade sintética; não demonstram OAuth Google funcional.
- `SQLiteLabAuditSink` é injetado explicitamente no teste de fluxo. Eventos de início, falha, login, logout, renovação e expiração são registados com hash do ator e sem código, token, nonce ou subject bruto. Isto valida integração laboratorial, não auditoria operacional ou transacional global.
- A factory modular permanece sem plugins por omissão e sem `auth.py`. `FLAREBO_BOOTSTRAP=legacy|modular` permanece inalterado e `legacy` continua predefinido. A app modular não tem ainda endpoints de login/callback/logout/renew; o fluxo é uma porta host-owned testada no contexto Flask.

## Matriz de responsabilidades após G36

| Responsabilidade de `auth.py` | Componente de destino | Estado G36 |
|---|---|---|
| Criação Flask e composição | `core.dashboard.create_modular_dashboard_app` | Factory reutilizável; não substitui o bootstrap real, que continua legado por omissão. |
| Configuração e segredos | `CoreConfig`, `SecretProvider` e host composition | Contratos existentes; leitura operacional continua em `auth.py`. |
| Identidade e contexto | `IdentityService`, `ClientContextResolver`, `HostingContextResolver` | Portas Core existentes; adapters ainda delegam em `clients.py`. |
| Autorização, memberships e delegações | `AuthorizationService`, `DelegationService` | Portas existentes; autoridade e revogação atuais continuam em `clients.py`/`support.py`. |
| Sessões, login, logout, renovação, expiração e revogação | `SessionLifecycleService`; flow OAuth chama transições do host | Interface completa e adapter sintético; transições legadas de estabelecimento/renovação exigem callbacks explícitos. |
| Provider OAuth, state, callback e validação de identidade | `core.oauth` + provider adapter confiável | Orquestração genérica e provas sintéticas; Google legado não migrado, sem rotas nem validação criptográfica implementada no Core. |
| CSRF | `SessionCSRF` + guards do Plugin Manager | Proteção central das rotas Core/plug-in continua; novos endpoints de autenticação requerem desenho explícito antes de registo. |
| Auditoria | `AuditSink` + `SQLiteLabAuditSink` | Fluxos OAuth sintéticos escrevem no sink por injeção; não há persistência operacional nem garantia de atomicidade com sessão. |
| Rotas/navegação e inicializadores | Plugin Manager e plugins | Composição modular explícita; catálogo legado, rotas restantes e chamadas `initialise()` mantêm-se em `auth.py`. |

### Limites e trabalho seguinte

1. Extrair adapters reais de identidade/sessão sem duplicar sessions, memberships ou revocation state; o Core não deve inventar o mapeamento de sessões de clientes.
2. Implementar provider Google no host com armazenamento seguro de segredos e validação criptográfica/audience/issuer/nonce; só depois criar endpoints protegidos por CSRF e testes de callback.
3. Instrumentar eventos Core de autorização, alteração de permissões e revogação na fonte de autoridade atual, definindo garantias transacionais e retenção antes de uma auditoria operacional.
4. Migrar grupos concretos de rotas e inicialização de `auth.py` com matriz de consumidores e verificação de ausência de registos duplicados. O bootstrap legado mantém-se como fallback.

**Conclusão G36:** foi criado um contrato e fluxo de identidade/sessão utilizável em laboratório, sem alteração do bootstrap ou OAuth real. O Dashboard modular não está independente do Core/host para autenticação operacional e não se declara completamente modularizado nem equivalente à publicação.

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

## Atualização G34-I

- `core.dashboard.create_modular_dashboard_app` reutiliza o Core API 1.1.0 e o catálogo único `core_plugin_sources`; o conjunto ativado vem sempre do chamador. Pode compor Core sem plugins, qualquer subconjunto ou os quatro plugins, sem imports específicos de plugin no bootstrap.
- A composição completa dos quatro plugins foi demonstrada com serviços sintéticos. Isso valida a compatibilidade do manager/factories, não liga Filer operacional, providers SQL, Stalwart ou workers Ticker.
- `core.dashboard_lab` continua a preparar explicitamente SQLite descartável e a montar apenas Support por omissão. Não inicializa schemas na factory Core.
- Dois clientes sintéticos foram exercitados na app modular: listagem e detalhe de Tickets respeitam `owner_client_id`; um cliente recebe 404 ao pedir o Ticket do outro.
- `auth.py` e a sua criação da aplicação não foram alterados. O runner continua com `legacy` predefinido. A publicação não foi consultada.

## Atualização G37-I — composição modular do Support legado

- `auth.py` já não regista diretamente `support.bp`; durante a composição do Dashboard legado chama `core.dashboard.mount_legacy_support(app)`. O helper monta os handlers existentes de `support.py` através do Plugin Manager comum, com a fonte `legacy-support` e apenas esse plugin ativado.
- A ponte reutiliza `clients.py` e `support.py` como autoridades de identidade/contexto/autorização e mantém CSRF compatível com `clients.csrf_required()`. Os handlers e a lógica de Tickets não foram alterados. A suite demonstra rotas e regras existentes, incluindo isolamento e revogação, no harness sintético.
- `core.app.mount_core_plugins` permite montar o mesmo manager numa app host durante a composição. A falha de descoberta/ativação exige descartar a app host: Flask não fornece rollback geral dos blueprints já registados. A função deve ser chamada antes de servir pedidos.
- Âmbito deliberadamente estreito: continuam em `auth.py` o bootstrap Flask, login e OAuth Google, sessões, navegação, inicializadores e registo das restantes áreas. O default `FLAREBO_BOOTSTRAP=legacy` não mudou. Esta etapa não declara o Dashboard completamente modularizado nem altera o fluxo operacional de autenticação.

## Atualização G38-I — composição do Dashboard legado através do Plugin Manager

- `auth.py` cria o host com `core.app.create_core_host_app` e termina a composição com `legacy_dashboard_composition.mount_legacy_dashboard`. Os 12 blueprints existentes (clients, activity, hosting, servers, databases, email, settings, PHP, resources, domains, files e Support) passam por fontes fixas do Plugin Manager, com dependências declaradas e políticas por endpoint/método. Os imports dos módulos e respetivos inicializadores foram retirados de `auth.py` e resolvidos pelo adapter durante montagem/lifecycle.
- A composição ativa em conjunto todos os adapters legacy; isto centraliza o registo e a aplicação da guarda Core, mas não demonstra que o Dashboard normal arranca ou funciona com cada módulo legacy removido/desativado. Os plugins nativos Filer, Maily, SQL-Eler e Ticker mantêm a composição Core independente previamente testada; nenhum código interno desses plugins foi alterado nesta etapa.
- `clients.py` continua autoridade de identidade, membership, autorização, delegações, contexto e persistência. `LegacyAuthorization` e os handlers existentes continuam a delegar nessa autoridade. A troca de contexto roda agora o CSRF através do ciclo de sessão Core se este estiver montado. Login/callback estabelecem sessão via `LegacySessionLifecycle`; logout invalida-a pela mesma interface.
- `auth.py` ainda contém configuração/leitura Google OAuth, Authlib e callbacks, rotas de login/logout, rotas próprias do host, navegação, context processors, hooks globais e monitorização. Assim, a redução de imports e registos diretos é real, mas o Dashboard continua parcialmente migrado e estruturalmente dependente do bootstrap legado.
- `SQLiteLabOAuthStateStore` acrescenta consumo atómico e expiração de state apenas para testes laboratoriais sintéticos. Não é utilizado pelo OAuth Google de `auth.py`, não é selecionado pelo bootstrap operacional e não valida OAuth real. A auditoria durável SQLite continua injetável somente na composição laboratorial.
- Os testes de regressão incluem migração de permissões/contas no modo laboratorial, sessão e CSRF após troca de conta, Support/Tickets, adapters legacy e a suite dos quatro plugins. Isto valida o harness local sintético; não comprova estado ou paridade da publicação.

## Atualização G39-I — seleção independente das interfaces administrativas

- `LEGACY_DASHBOARD_MODULES` é configuração confiável do composition root. `auth.py` obtém o valor de `FLAREBO_LEGACY_MODULES`; ausente mantém as 12 interfaces administrativas ativas por compatibilidade, vazio deixa apenas Core/portal. IDs desconhecidos ou dependências não selecionadas falham antes de imports opcionais, blueprints ou inicializações.
- A blueprint `clients` foi dividida entre `client_admin` (opcional) e o endpoint namespace `clients` (portal obrigatório). A autoridade `clients.py` de identidade, sessões legadas, contexto, memberships, permissões, delegações e revogações permanece fundamental e não pode ser desativada. Paths e métodos HTTP foram preservados.
- Cada interface administrativa possui `PluginSource` individual no Plugin Manager comum, manifesto Core API 1.1.0, política route/method, lifecycle e estado próprio. O catálogo confiável continua estático; fontes desativadas são descobertas por metadados, sem carregar os módulos opcionais. `LEGACY_DASHBOARD_PLUGIN_CONFIG` fornece configuração namespaced por ID via `CoreConfig`; os adapters atuais não consomem valores próprios.
- Dependências exigidas refletem o esquema e imports atuais: servers → hosting; databases → hosting + servers; settings → Email; PHP/resources/domains/files → hosting. Essas dependências não são ativadas implicitamente. A lista, URLs/endpoints/métodos/permissões, callbacks, efeitos e estados está em [G39-DEPENDENCY-INVENTORY.json](G39-DEPENDENCY-INVENTORY.json).
- O portal de cliente, `legacy-core-foundation` e `legacy-dashboard-state` permanecem obrigatórios. Os backfills continuam como source separado, condicionado aos módulos de schema e fechado fora de `FLAREBO_LAB=1`. Inicializações locais só começam após validar a composição de rotas; uma falha de inicialização aborta a criação da app, mas não há rollback SQLite dos `CREATE TABLE IF NOT EXISTS` anteriores.
- Default G39 conserva todas as rotas G38. A comparação local encontrou os mesmos 225 pares caminho/método e 192 políticas Core por caminho/método. Não prova paridade da aplicação publicada.
- Independência demonstrada: ausência, desativação e carregamento isolado com dependências explícitas. Independência ainda não demonstrada: hot update, instalação/release individual ou substituição do Core. `clients.py`, módulos legacy, templates e processo continuam partilhados; auth.py ainda contém OAuth Google, sessão, rotas do host, hooks e monitorização.

## Revisão central G38

- A central integrou seletivamente os commits be29e7047b40bae03d1cfabe48f56d6f0b50e70d e ac8f6618e7a191b549aef1af476fac598b26e5e8, ambos descendentes diretos da G37. Os doze blueprints existentes e o estado do Dashboard são montados pelo Plugin Manager; as fontes e dependências legacy permanecem fixas no composition root.
- A revisão ajustou servers.client_backups para hosting:view, coerente com o caminho legacy /dashboard/client/hosting/... e com o controlo de módulo anterior. Acrescentou regressão de permissão individual.
- Os backfills migrate_client_permissions e migrate_user_accounts foram retirados do lifecycle de legacy-clients e colocados num adapter dependente dos schemas hosting, servers, databases e email. Executam apenas quando FLAREBO_LAB=1; o bootstrap encaminha esse sinal explicitamente para app.config, e testes sintéticos validam a ordem. Em modo normal estes backfills continuam desativados e exigem procedimento de migração aprovado antes de qualquer versão que dependa de dados ainda não backfilled.
- O manager protege cada método dos blueprints com política explícita e CSRF central. A autorização continua a delegar em clients.py/support.py e os handlers mantêm as suas verificações de recurso. A montagem é feita numa app ainda não servida; Flask não desfaz registos parciais, pelo que qualquer erro de composição tem de abortar o arranque e descartar a instância.
- Resultado: controlo centralizado de registo/lifecycle confirmado; independência por módulo, OAuth Google no Core, bootstrap modular predefinido e equivalência operacional não demonstrados. Ver G38-CENTRAL-REVIEW.md.
