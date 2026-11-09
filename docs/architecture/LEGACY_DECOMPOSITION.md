# Decomposição do legacy — estado G57 e inventário histórico G49

## Overlay atual — G57 ligação de preferências

- O caminho default do store de preferências já não depende diretamente de `clients.connect`; a factory SQLite está no módulo Core `core/legacy_modules/dashboard_preferences_store.py` e recebe o caminho `CLIENTS_DB` do host.
- A ligação continua a abrir o mesmo ficheiro SQLite e a usar as tabelas/schema legacy. Isto remove uma dependência direta do conector Python, não a dependência física nem a autoridade de dados legacy.
- A validação de ficheiro existente seguida de `sqlite3.connect` tem uma janela TOCTOU; não declarar equivalente ao modo SQLite `rw` nem independente do filesystem legacy.
- Suite G57 após adaptação: 887 executados, 870 aprovados, 17 ignorados, zero falhas. Auditoria Seth G57 ainda pendente.
- Ver [relatório G57](../core/G57-I-REPORT.md) e [manifesto G57](../core/G57-integration-manifest.json).

## Overlay actual — G55 preferências do Dashboard

Base G54 congelada: `a71ee1a60f530024e327a3c15df6adce53bd3033`.

- `core/dashboard.py` injecta `DashboardPreferencesPort` no limite host antes de instalar a shell. `core/dashboard_shell.py` usa a porta para ler/alterar pins e já não importa `core.dashboard_preferences` nem `clients.py`.
- A implementação fornecida por omissão é `LegacyDashboardPreferences`: valida subject/função/conta contra a authority do Plugin Manager, obtém o contexto activo no servidor, revalida membership/delegação por operação e chama o repositório transitório existente.
- Uma sessão autenticada sem conta seleccionada pode ler uma lista de pins vazia; a mutação permanece recusada até existir contexto. A shell volta a filtrar rotas por políticas Core antes de disponibilizar ferramentas à operação de pins.
- A persistência continua fisicamente dependente de `core.dashboard_preferences` e `clients.py`; G55 estabelece uma fronteira e não uma extração física completa. Não cria tabela, migração ou store paralela.
- Suite final: 861 executados, 844 aprovados, 17 ignorados, zero falhas/erros. Os 10 testes Linux Engine/Filer e 7 Email legacy continuam pendentes.
- Evidência detalhada e limites: [relatório G55](../core/G55-I-REPORT.md). A auditoria Seth G54 assinalou um hash stale no manifesto histórico `ACTIVE_MISSIONS.md`; G54 ficou intacta e a proveniência G55 é calculada de novo.

**Próxima fronteira candidata:** extrair o repositório de preferências para uma porta de armazenamento host-owned, preservando as chaves `principal/context_id/access_id`, os defaults e a selecção vazia explícita. A mudança deve preservar o SQLite sintético e ser auditada por concorrência e revogação antes de remover o adapter sobre `clients.py`.

## Overlay actual — G54 Dashboard read model

Base G53: `9a190e54f9bcf9c1bdf503d0c96d49b3faa5f88c`.

- `core/dashboard_shell.py` deixou de importar directamente `clients`, `support` e `tool_catalog` para construir o catálogo e o contexto de landing. A composição host instala a porta `DashboardReadModel` e o adapter transitório `LegacyDashboardReadModel`.
- O adapter volta a consultar a autoridade Core de identidade, `clients.current_user/current_account_context/user_contexts/client_module_links`, permissões de Support e disponibilidade das rotas em cada pedido. Não mantém cache, não executa SQL próprio nem inicia operações externas.
- A leitura continua fisicamente dependente dos handlers legacy `clients.py`, `support.py` e `tool_catalog.py`; a extracção é de fronteira e ownership, não independência de implementação.
- `core/dashboard_preferences.py` permanece ligado directamente a `clients.py` para ler/gravar pins e preferências. `auth.py`, `legacy_dashboard_composition.py` e inicializadores/handlers também permanecem no caminho operacional.
- G54 acrescenta evidência de sessão/contexto por HTTP e revogação de memberships/delegações antes dos pedidos de landing e Tickets. A paridade completa, OAuth operacional e os 17 testes ignorados permanecem não verificados.
- Evidência detalhada, origem, resultados e limitações: [relatório G54](../core/G54-I-REPORT.md).

**Próxima fronteira candidata:** `DashboardPreferencesPort`, com escopo derivado da mesma authority, protecção CSRF Core e revalidação de conta/delegação por operação. A implementação deve preservar o comportamento legacy e demonstrar isolamento antes de mover persistência.

---

# Decomposição do legacy — G49 (inventário inicial)

**Base observada:** `3ef09db72bc3d8255c83a051ff1b9d51a9bed243` (`integration/g48-convergencia`).  
**Estado:** inventário inicial; sujeito a revisão independente G48 e aos relatórios Prism/Nexus/Forge.

## Mapa de composição

```text
WSGI legacy: auth.py
  ├─ regista login/callback/logout e handlers Dashboard próprios
  ├─ importa e configura Authlib/Google durante a importação do módulo
  └─ mount_legacy_dashboard(app)
       └─ legacy_dashboard_composition.py
            ├─ declara políticas por blueprint/endpoint/método
            ├─ seleciona módulos e dependências
            ├─ cria adaptadores de lifecycle para blueprints existentes
            ├─ monta Core Plugin Manager e guards
            └─ inicializa clients e os módulos legacy selecionados

WSGI modular/laboratorial: core/dashboard.py
  ├─ core/app.py → PluginManager (Core API 1.1)
  ├─ core/plugin_sources.py / plugin_distributions.py → descoberta e integridade
  ├─ core/legacy_adapters.py → identidade, autorização, sessão, auditoria e contexto
  ├─ legacy_dashboard_composition.py → compatibilidade com handlers legacy
  ├─ core/dashboard_shell.py → shell, menu, pesquisa e preferências
  └─ packages: Activity, Filer, Maily, SQL-Eler, Ticker
```

O diagrama representa dependências de composição/importação observadas no código, não prova paridade funcional nem ativação operacional.

## Classificação inicial

| Área | Classificação | Evidência/limite |
|---|---|---|
| `core/contracts.py`, `core/plugins.py`, `core/app.py`, `core/csrf.py` | Core legítimo | Contratos, host/manager, guard central e composição. |
| `auth.py` | Legacy necessário e fronteira de risco | Ainda declara login, OAuth callback, logout, catálogo/navegação e handlers Dashboard; também é ponto de configuração do host. O ficheiro lê configuração do host durante importação, pelo que não deve ser importado em auditoria sem harness sintético. |
| `legacy_dashboard_composition.py` | Adaptador temporário crítico | Mantém `_MODULES`, políticas, dependências, seleção/substituição de módulos, inicializadores e montagem. Em vários casos importa o módulo Python original para criar blueprint ou chamar `initialise()`. |
| `clients.py` | Autoridade legacy ainda central | SQLite, identidade de cliente, sessão/contexto, grants, delegações, revogação, CSRF legacy e rotas de clientes. Tem dependentes em vários módulos; não é seguro removê-lo por etiqueta. |
| `hosting.py`, `servers.py`, `databases.py`, `email_manager.py`, `settings.py`, `php_manager.py`, `resources.py`, `domain_manager.py`, `support.py` | Handlers/serviços legacy | Continuam a fornecer rotas, lógica de domínio e inicializadores através dos adapters de composição. A presença de um plugin paralelo não prova substituição completa. |
| `core/legacy_adapters.py`, `core/legacy_modules/**` | Adaptadores temporários | Ponte para authorities e fontes de leitura antigas; `legacy-monitoring` é GET-only, opt-in e exige provider explícito. |
| Packages Activity/Filer/Maily/SQL-Eler/Ticker | Plugins versionados e/ou adapters | Integridade/distribuição é tratada pelo Core; vários contratos ainda dependem de ports/serviços host e podem coexistir com módulos legacy. |
| `dev/run_local.py`, `dev/dashboard_lab.py` e testes | Harness/laboratório | Composição e fixtures sintéticas; não constituem prova de configuração operacional. |

## Dependências de alto risco

- Identidade/autorização: `auth.py` → `clients.py` e `core/legacy_adapters.py`; módulos de cliente e plugins recorrem a ports/handlers da autoridade central.
- Lifecycle: `legacy_dashboard_composition.py` mapeia dependências e inicializadores; exemplos observados incluem Settings → Email, Activity → Hosting/Servers, Databases → Hosting/Servers, PHP/Resources/Domains → Hosting e os módulos → `legacy-core-foundation`.
- UI: handlers legacy continuam a renderizar templates partilhados; mover um template sem mapear endpoint, permissões, contexto e mutações pode quebrar ambos os bootstraps.
- OAuth: o fluxo Core é provider-neutral e sem rede própria; o callback operacional em `auth.py` usa `SessionOAuthStateStore`, explicitamente não seguro para consumo concorrente. A store SQLite atómica G48 é de laboratório/injeção e ainda não está ligada ao callback operacional.
- Funcionalidades: G48 declara 16 lacunas funcionais HTTP, duas revisões quick-actions/CSRF e três métodos de callback não verificados; os 17 testes ignorados mantêm-se pendentes.

## Critério para extração

Uma extração só conta como independente quando deixa de importar o handler legacy, possui ports explícitas e lifecycle/configuração próprios, mantém políticas e contexto equivalentes, tolera ausência/desativação, e tem testes HTTP negativos e positivos. Registo via Plugin Manager, isoladamente, é apenas composição modular.

**Não verificado:** mapa de imports completo gerado por execução instrumentada, efeitos laterais de todos os inicializadores, chamadas operacionais reais, e inventário final Prism/Nexus/Forge.

## G56 — preferências do Dashboard

- Contrato novo: `DashboardPreferencesStore`; o Core continua a consumir `DashboardPreferencesPort`.
- Queries SQL transferidas para `core/legacy_modules/dashboard_preferences_store.py`; `core/dashboard_preferences.py` é agora uma façade de compatibilidade.
- `LegacyDashboardPreferences` deriva scope por identidade/contexto corrente e revalida por operação; contexto sem conta não permite escrita.
- A composição admite store injetado; por omissão continua a usar SQLite legacy via `clients.connect`.
- Esquema/tabelas/chaves preservados; nenhuma migration ou DDL foi adicionada ao store.
- G56 demonstra substituibilidade do storage em laboratório, não independência física do caminho default nem equivalência operacional. Suite 877 executados, 860 aprovados, 17 ignorados, sem falhas.
