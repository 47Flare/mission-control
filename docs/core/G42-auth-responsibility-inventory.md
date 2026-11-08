# G42 — Inventário de responsabilidades do bootstrap legado

Estado observado na base G41.1 (`217a9cbd70e449c8339006debc2a592a04796cf9`).
Este inventário descreve código, não certifica equivalência operacional.

| Responsabilidade | Local atual | Classificação | Dependência/limite |
|---|---|---|---|
| Criação/configuração Flask e leitura da chave | `auth.py` no import | HOST / LEGACY | Lê ficheiros operacionais absolutos antes da app estar disponível; não reutilizável em laboratório sem importar o módulo. |
| Registo dos 12 blueprints | `legacy_dashboard_composition.mount_legacy_dashboard` | HOST transitório | Plugin Manager, adapters e políticas explícitas; handlers continuam em módulos legados. |
| Schemas e inicializadores | Lifecycle dos adapters legados e `clients.initialise()` | HOST / LEGACY | Há criação de schemas no arranque; backfills de contas estão condicionados a `FLAREBO_LAB=1`. Não declarar sem efeitos de schema. |
| Identidade de sessão | `core.legacy_adapters.LegacySessionIdentity` → `clients.py` | CORE transitório | Reutiliza a sessão assinada existente e a autoridade de clientes; não cria store paralela. |
| Estabelecimento/renovação/invalidação | `LegacySessionLifecycle` + callbacks em `legacy_dashboard_composition.py`; logout em `auth.py` | CORE/HOST transitório | Estabelecimento de identidade cliente depende de `clients.py`; política de cookie/expiração continua em `auth.py`. |
| CSRF | Core `SessionCSRF` / adapter `LegacyCSRFGuard`, mais verificações legadas | CORE parcial | Guard central para rotas Plugin Manager; rotas diretamente registadas em `auth.py` ainda têm verificações próprias. |
| Login e OAuth Google | Rotas e Authlib em `auth.py`; lógica provider-neutral em `core/oauth.py` | HOST / LEGACY | Core flow é injetável e sem rede própria, mas ainda não substitui callbacks públicos nem o provider operacional. |
| State OAuth | `SessionOAuthStateStore`; `SQLiteLabOAuthStateStore` para laboratório | LEGACY / LAB | A store SQLite tem consumo atómico sintético; não está ligada ao fluxo operacional. A store assinada não é segura contra consumo concorrente. |
| Autorização/permissões/delegações | `LegacyAuthorization` → `clients.py` e `support.py` | CORE transitório | Fonte de decisão permanece nos serviços existentes; adapters não são uma autoridade independente. |
| Catálogo e navegação | `tool_catalog.py`, context processors e rotas de `auth.py` | HOST / LEGACY | Menu Plugin Manager existe, mas Dashboard inicial e catálogo global continuam no bootstrap. |
| Pins e quick actions | Rota e context processor em `auth.py`; tabelas em composição legado | LEGACY | Persistência no SQLite de clientes; a composição modular atual não expõe o mesmo fluxo. |
| Monitorização/domínios/incidentes | Rotas em `auth.py`, `monitor_command`, SSH e sockets | PLUGIN potencial / LEGACY | Pode iniciar subprocessos e ligações; não transportar para o laboratório nem executar na G42. |
| Hooks e cabeçalhos | `auth.py` e composição de cada laboratório | HOST / LEGACY | Proxy HMAC, autorização por caminho, CSP e revalidação estão distribuídos. Ordem depende do registo. |
| Suporte/Tickets | `support.py` montado por Plugin Manager e adapters | PLUGIN em transição | Compartilha identidade/permissões de `clients.py`; não confundir com Ticker. |
| Erros e filtros de templates | `auth.py` e fábricas laboratoriais | HOST / LEGACY | Não existe ainda uma política única de erros/filtros para todas as composições. |

## Alteração G42.1

`create_core_app` aceita agora `host_config` separado do `CoreConfig` dos plugins e
aplica essa configuração à aplicação Flask antes da montagem do Plugin Manager.
`create_modular_dashboard_app` expõe o mesmo parâmetro. Isto permite compor uma
app nova sem carregar `auth.py` nem misturar configuração do host com a dos
plugins. Não migra, por si só, as rotas nem os inicializadores operacionais.

## Limites confirmados

- `auth.py` continua a ler credenciais/chaves e a configurar Authlib no import.
- O bootstrap modular existente não importa `auth.py`, mas o caminho laboratorial
  atual compõe Support/Tickets, não todas as páginas e ações do Dashboard.
- A criação de uma app Flask nova continua a ser necessária se a composição de
  plugins falhar após registo staged; Flask não oferece rollback geral de
  blueprints.
- Não foram consultados CTs, serviços externos, credenciais operacionais nem
  bases operacionais.
