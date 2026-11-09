# G43 — Relatório de execução do Dashboard modular

## A — Git

- Branch: `integration/g43-dashboard-modular-functional`.
- Worktree: `C:\Users\Montas\Documents\47flare\worktrees\integration-bo-g4-g43`.
- Base: `437cb164adf9f7d37585ab8402ca99eeda57ddb2` (G42).
- Commits G43: G43.1 `66e2c68f01f1173c3a4165467350a959c9ce43d9`; G43.2 `6f3788b90fa10c7200e63c6c2e9f0d913ad173cf`; G43.3 `23a2118a015b21bbe239efb49137b970d99b4fe8`. O commit documental/manifesto é registado separadamente.
- A worktree foi criada isoladamente a partir da base indicada. G42 e as worktrees dos agentes não foram alteradas. Não houve push nem publicação.

## Resumo executivo

- **CONFIRMADO** — `FLAREBO_BOOTSTRAP=modular` no runner local usa a composition root modular e a shell Core; o modo `legacy` continua predefinido.
- **CONFIRMADO** — Fluxos HTTP sintéticos cobrem login/callback, sessão, renovação, logout, CSRF, expiração, replay, seleção de contexto e revogação.
- **CONFIRMADO** — A store OAuth também foi verificada em dois processos Python distintos, com consumo único e `integrity_check` da SQLite sintética.
- **CONFIRMADO** — Superadmin, cliente e delegado usam a mesma rota inicial `/dashboard/`; o cliente não é redirecionado para o portal legado.
- **CONFIRMADO** — O caminho modular não importa `auth.py`; o teste instala um guard de importação durante a seleção real do runner.
- **CONFIRMADO** — As cinco wheels G41.1 foram verificadas por SHA-256, instaladas sem rede numa venv descartável e as cinco factories foram carregadas pelo loader com bytecode desativado e caches removidas.
- **CONFIRMADO** — A suite central passa: 628 contabilizados, 611 aprovados, 17 ignorados, zero falhas.
- **CONDICIONADO** — A verificação das distribuições exige impedir caches `.pyc` sem hash no `RECORD`; uma instalação Python padrão gerou estes ficheiros e o loader recusou-os. A carga numa instalação padrão após reinícios não foi demonstrada.
- **NÃO VERIFICADO** — OAuth Google real, persistência de sessão operacional, paridade com a publicação e validação Linux.
- Parecer global: **GO para laboratório sintético; NO-GO para ativação operacional ou alegação de paridade**.

## B — Bootstrap

O runner `dev/run_local.py` mantém `legacy` como predefinição. Com `FLAREBO_BOOTSTRAP=modular`, seleciona `create_modular_dashboard_lab_app`, que compõe a shell e o Support/Tickets através do Core/Plugin Manager. O parâmetro da composição inclui a interface Dashboard legado onde necessário para preservar handlers existentes; a shell é a página inicial do mesmo host, não uma factory secundária sem uso.

O bootstrap modular não importa `auth.py`. O teste do runner executa o mesmo seletor que a ferramenta local e bloqueia explicitamente qualquer import de `auth`. O arranque e os pedidos são locais, com sockets de saída e subprocessos bloqueados. A raiz SQLite sintética pode ser fornecida por `FLAREBO_LAB_ROOT`; o runner aceita apenas um diretório local, absoluto, existente e não symlink. O harness G9 aponta-a para a sandbox descartável da suite.

## C — Autenticação, OAuth e sessões

`core/lab_auth.py` liga endpoints HTTP estritamente laboratoriais ao `CoreOAuthFlow`, ao provider falso e à store SQLite de state. A ativação exige simultaneamente `FLAREBO_LAB=1`, `CORE_LAB_AUTH_ENABLED=True` e uma lista finita de fixtures configuradas; a factory rejeita configurações incompletas. Não existe autenticação sintética no bootstrap operacional.

O fluxo de callback conserva state de utilização única e binding ao fixture autorizado. Um HMAC interno de laboratório impede trocar o código de cliente por um código de administrador. A camada de sessão estabelece identidade através dos registos existentes de utilizadores/clientes, verifica contextos e delegações atuais, aplica TTL finito, roda CSRF na renovação e invalida identidade no logout. Os testes cobrem state inválido/repetido, expiração, falha da store, renovação e logout com CSRF.

A store demonstrou consumo atómico concorrente, reconstrução do objeto store e persistência entre dois processos Python distintos, sobre a mesma SQLite sintética; o segundo processo consumiu o state uma vez, recusou a repetição e obteve `PRAGMA integrity_check = ok`. A store não é declarada adequada a múltiplas instâncias operacionais ou a uma infraestrutura de sessão partilhada. O provider Google real e o callback Authlib de produção continuam em `auth.py`, não foram ligados nem testados nesta missão.

## D — Dashboard

Superadmin, cliente e delegado veem `/dashboard/` na mesma aplicação. A shell usa a identidade/contexto do Core e o catálogo existente; links são limitados por rota montada, configuração e autorização. O cliente tem acesso aos Tickets sintéticos permitidos e recebe 403 em rota administrativa. Cliente B não lê Ticket do cliente A. O delegado só seleciona contexto autorizado; a revogação da delegação bloqueia o pedido seguinte.

Pins reutilizam as tabelas/preferências existentes e ficam no contexto de identidade/conta, sem criar uma store paralela. Quick actions e alterações de pins exigem CSRF e o endpoint revalida autorização. Testes também confirmam que os links administrativos não aparecem na página do cliente.

O objetivo da missão foi ligar a experiência e preservar os módulos disponíveis, não reproduzir toda a superfície do Dashboard comercial/legado. Não foi demonstrada paridade integral da pesquisa, de todas as páginas administrativas, nem de cada ação histórica.

## E — Distribuições e plugins

As cinco wheels locais foram re-hashadas e comparadas com `G41.1-integration-manifest.json`:

| Plugin | Distribuição/versão | SHA-256 | Resultado isolado |
|---|---|---|---|
| Activity | `47flare-legacy-activity-plugin` 1.0.2 | `64dba6e4d97c6518cfe4033ef9a9f4658167d15abebfbb29cf82b631395bdc53` | Factory carregada |
| Filer | `47flare-filer-plugin` 1.0.1 | `4f5f7d42ca02328a92007ad64f32cbfe76453b5f778821ba363f169fe888bee7` | Factory carregada |
| Maily | `47flare-maily-plugin` 1.2.0 | `4c3b9a22e42ff796a7224e50c5b4b865cf8ac45858918773668a0450a59f7630` | Factory carregada |
| SQL-Eler | `47flare-database-manager` 1.0.0 | `1540e2857e33352ffb0a8abf64e3f51ba21675fb2ac0e465156f8b1114ac77cf` | Factory carregada |
| Ticker | `47flare-ticker-plugin` 1.0.1 | `e9f02502810ca9d21e32e13a6d9e7b5ce869f88522a214abdd6ae41ad0e81a9e` | Factory carregada |

Foi usada uma venv própria, dependências BO instaladas pelo lock e wheelhouse offline, e as wheels de plugin instaladas por caminho local com `--no-index --no-deps`. O `pip check` passou. Não foram ativadas rotas/serviços operacionais dos plugins.

**Limite importante do loader:** na primeira tentativa, a instalação gerou `__pycache__/*.pyc` sem hash `RECORD`; o resolver recusou essas entradas. Para provar a resolução e carga das factories, removi os caches apenas da venv descartável e usei Python com `-B`. Isto não altera a proveniência das wheels, mas revela que uma instalação normal/rearranque não está validada e pode falhar fechada. Corrigir a política de bytecode do loader/instalador requer uma revisão Core separada, sem relaxar a verificação de código fonte e recursos.

Plugins carregáveis não significam módulos ativos ou funcionalidade operacional disponível. Filer continua sem adaptador operacional; Maily sem escrita e diagnóstico reais; SQL-Eler sem provider MariaDB; Ticker sem workers/transportes. O Core sem plugins também passa os testes.

## F — Segurança

- Sessões, identidade, conta, permissões, delegações e revogações continuam ancoradas nas autoridades existentes; seleção de contexto não concede associação.
- Guards Core e validações dos handlers continuam ativos; mutações exigem CSRF e autorização separadamente.
- O callback sintético é restrito às fixtures configuradas e a execução não contacta rede externa.
- Os testes incluem cliente errado, delegado sem contexto, revogação, sessão expirada, CSRF ausente, replay, callback adulterado e falta de autorização.
- Não foram usados credenciais, dados de clientes, serviços, CTs ou bases operacionais.

## G — Testes

Ambiente: Windows, venv local da worktree, CPython 3.12.14, dependências BO instaladas offline da wheelhouse autorizada.

- `dev/test.ps1`: **628 executados; 611 aprovados; 17 ignorados; 0 falhas/erros**.
- Os 17 ignorados mantêm-se separados: 10 testes Linux Filer e 7 testes Email legacy. Não contam como aprovados.
- `tests.test_modular_dashboard_lab` + `tests.test_core_identity_oauth`: **29 aprovados** após configuração de laboratório/PYTHONPATH do harness.
- Instalação/discovery de wheels: cinco distribuições verificadas e cinco factories carregadas na venv descartável, com bytecode/cache controlados. Não é um teste de endpoints operacionais de cada plugin.
- Reinício OAuth: duas execuções separadas do Python partilharam a SQLite sintética; o segundo processo consumiu o state, a repetição foi recusada e `integrity_check` devolveu `ok`.
- `git diff --check`: passou após as alterações de código.
- Linux, restart real do processo OAuth e execução contra Google/publicação: não executados.

## H — Matriz de paridade observável

| Área | Bootstrap legado | Bootstrap modular G43 | Publicação |
|---|---|---|---|
| Entrada do Dashboard | Rotas legadas e portal de cliente | `/dashboard/` unificado; mesma app para fixtures admin/cliente/delegado | NÃO VERIFICADO |
| Login/callback | Google/Authlib em `auth.py` | HTTP Core com provider e fixtures sintéticos apenas | NÃO VERIFICADO |
| Sessões/logout | Cookie/sessão legado | Sessão Core sintética com TTL/CSRF/logout | NÃO VERIFICADO |
| Superadmin | Interfaces legadas existentes | Shell e links administrativos autorizados; não todas as ações comparadas | NÃO VERIFICADO |
| Cliente | Portal legado próprio | Shell unificada, contexto atual, Tickets sintéticos; sem redireção | NÃO VERIFICADO |
| Delegações | Autoridade em `clients.py`/handlers | Contexto revalidado por pedido e revogação observada | NÃO VERIFICADO |
| Pesquisa/catálogo | Implementação legada | Catálogo/rotas montadas suportam a shell; equivalência completa não demonstrada | NÃO VERIFICADO |
| Pins/quick actions | Preferências existentes | Reutiliza armazenamento e exige CSRF; coberto sinteticamente | NÃO VERIFICADO |
| Support/Tickets | Handler legado | Montado via Core; testes de isolamento e permissões | NÃO VERIFICADO |
| Plugins | Composição legacy/Core conforme módulos disponíveis | Loader encontra cinco wheels no probe controlado; serviços continuam fechados | NÃO VERIFICADO |

Não foi contactado o URL publicado. Não se declara equivalência de rotas ou comportamento entre candidato e publicação.

## I — Dependências restantes

| Dependência | Classe | Limite |
|---|---|---|
| `clients.py` | A — autoridade legítima | Continua a fonte de identidade, utilizadores, memberships, contexto, autorização e delegações. A modularização não cria uma segunda base de utilizadores. |
| `support.py` | B/C — adapter transitório | Os handlers Tickets existentes são montados via Plugin Manager; regras de tickets continuam no módulo legado. |
| `legacy_dashboard_composition.py` e handlers administrativos | B/C | A shell conserva interfaces existentes por composição/adapters. Não há substituição independente de todos os handlers. |
| `hosting.py`, `servers.py`, `databases.py`, `email_manager.py`, `file_manager.py` | C/D/E | Permanecem consumidores/provedores legados em rotas não substituídas; os providers operacionais não foram validados. |
| `auth.py` / Authlib / Google | D — operacional por validar | Mantém login e callback real. Não foi importado pelo bootstrap modular nem refatorado; a integração de autenticação operacional permanece futura. |
| Store OAuth SQLite | D — laboratório | Atomicidade local demonstrada; persistência compartilhada entre processos/instâncias não demonstrada. |
| Distribuições Python | C — instalação | Caches `.pyc` não hashados impedem a resolução atual após instalação convencional; requer decisão central de empacotamento/loader. |

## J — Métricas G43

| # | Métrica | Resultado | Evidência/limite |
|---:|---|---|---|
| 1 | Runner modular usa shell | SIM | Teste executa `dev/run_local.py` pelo seletor real e consulta `/dashboard/`. |
| 2 | Login HTTP modular | SIM | `GET /__lab/login/<fixture>` e callback provider falso. |
| 3 | Logout HTTP modular | SIM | POST protegido por CSRF e sessão invalidada. |
| 4 | Callback OAuth simulado HTTP | SIM | State, replay e adulteração testados por pedidos HTTP. |
| 5 | Store OAuth atómica | SIM | Concorrência, expiração, consumo único e probe em dois processos com SQLite sintética; não valida serviço partilhado multi-instância. |
| 6 | Dashboard Superadmin | SIM | Login fixture e página/links autorizados. |
| 7 | Dashboard cliente | SIM | `/dashboard/` serve shell de cliente e Tickets autorizado. |
| 8 | Cliente sem redireção legado | SIM | O teste confirma a rota `/dashboard/` como destino final. |
| 9 | Delegações aplicadas | SIM | Contexto permitido, contexto indevido recusado e revogação imediata. |
| 10 | Navegação por permissões | SIM, parcial | Cliente não recebe link admin; guards de rota também recusam acesso; cobertura de toda a navegação legado não demonstrada. |
| 11 | Cinco distribuições compatíveis | SIM, condicionado | Cinco wheels e factories verificadas/carregadas na venv descartável sob política sem bytecode; instalação normal permanece bloqueada pelo problema `.pyc`. |
| 12 | Core sem plugins | SIM | Teste específico `test_modular_dashboard_factory_with_core_only_has_no_plugin_routes` e suite. |
| 13 | Modular sem importar `auth.py` | SIM | Import hook falha imediatamente se `auth` for importado no runner modular. |
| 14 | Bootstrap legado preservado | SIM | Legacy continua default e testes da suite passam. |

## Pareceres por subsistema

| Subsistema | Parecer |
|---|---|
| Bootstrap modular de laboratório | **GO** |
| Fluxos HTTP sintéticos e isolamento de cliente/delegação | **GO para laboratório** |
| Composição Core/Plugin Manager | **GO condicionado** — as wheels carregam sob ambiente sem bytecode; a instalação Python convencional ainda não é fiável pelo problema `.pyc`/RECORD. |
| Preservação bootstrap legacy | **GO** |
| OAuth Google, sessão operacional e paridade publicada | **NO-GO / NÃO VERIFICADO** |
| Operações Stalwart, MariaDB, Filer/Ticker reais | **Desligadas; não autorizadas nem testadas** |

**Conclusão:** o critério final de G43 foi atingido no âmbito estritamente laboratorial: o runner modular executa a shell e serve fluxos HTTP sintéticos de autenticação/sessão/navegação para Superadmin e cliente. A candidata não está pronta para operação ou publicação.
