# G45-V — Administrative Dashboard Parity

## Base e resultado

- Branch/worktree: `feature/g45-admin-parity` / `worktrees/integration-bo-g45-vega`.
- Base: commit consolidado `67ed73b2ad04d74a37f0a752ff9585bd24207788`.
- Bootstrap modular testado pelo entrypoint real `dev/run_local.py` com `FLAREBO_LAB=1` e `FLAREBO_BOOTSTRAP=modular`.
- O menu, pesquisa, catálogo, pins e preferências são os componentes G44 já consolidados. Esta entrega preserva-os e melhora o tratamento das páginas administrativas cujo blueprint está montado, mas cuja dependência sintética não está preparada.
- Nenhum handler de negócio, `auth.py`, loader, OAuth, sessão, pacote especializado ou operação real foi alterado.

## Matriz de paridade

As páginas legacy são servidas por blueprints existentes na composição modular. `IMPLEMENTADO via handler existente` quer dizer que a página e as suas guards são montadas; não quer dizer que o fornecedor/serviço real esteja disponível.

| Área | Estado no modular G45 | URL / handler | Permissão / diferença observada |
|---|---|---|---|
| Superadmin | IMPLEMENTADO | `/dashboard/` — `core.dashboard_shell.dashboard_home` | Identidade Core `superadmin`; catálogo admin filtrado por rota GET. |
| Cliente | IMPLEMENTADO | `/dashboard/` — shell modular | Identidade Core `client`; entra na mesma shell e não é redireccionado ao portal legado. Páginas de recurso continuam a usar guards cliente existentes. |
| Delegado | IMPLEMENTADO (Support/contexto); PARCIAL (restantes módulos) | `/dashboard/select-account`, `/dashboard/tickets` | Contexto vem de `clients.user_contexts`; grants e revogação são validados no backend. A cobertura de delegação no runner concentra-se em Tickets. |
| Selecção de conta | IMPLEMENTADA | GET/POST `/dashboard/select-account` — `clients.select_account_page` / `clients.select_account` | CSRF, contexto autorizado e rotação de contexto no handler actual. |
| Gestão de clientes | IMPLEMENTADA via handler existente | GET `/dashboard/clients`, `/dashboard/clients/<id>`; POSTs no mesmo prefixo — `clients.py` | Superadmin; POSTs preservam CSRF e autorização. HTTP comparado entre bootstrap legacy e modular com conteúdo sintético. |
| Alojamentos | PARCIAL / indisponível no runner | GET `/dashboard/hosting`, `/dashboard/hosting/<id>` — `hosting.py` | Handler exige admin ou associação cliente. Sem `hosting_assignments`/inventário sintético, modular devolve 503 explícito; sem execução de inventário real. |
| Domínios/configuração | PARCIAL / indisponível no runner | GET `/dashboard/domain-config`, `/dashboard/client/domains`; POST `/dashboard/domain-config/<id>` — `domain_manager.py` | Handler usa grants `domains:view/manage`; página informa “Inventário indisponível” (503). Configuração é pretendida no painel, não aplicada a DNS/TLS. |
| Monitorização/incidentes | AUSENTE no bootstrap modular | `/dashboard/domains`, `/dashboard/incidents/<id>` | Rotas de monitorização estão no bootstrap `auth.py`, não na composição modular seleccionada. `/dashboard/domains` é 404 e não surge como link. Não alterado `auth.py`. |
| Servidores | PARCIAL / indisponível no runner | GET `/dashboard/servers`, `/dashboard/servers/<id>`; POSTs em `/dashboard/servers/...` — `servers.py` | Policies admin `servers:view/manage`; faltam tabelas do módulo no runner e a shell devolve 503 explícito. Não sincroniza servidor. |
| PHP | PARCIAL / indisponível no runner | GET `/dashboard/php`, `/dashboard/php/<id>`; cliente `/dashboard/client/php` — `php_manager.py` | `php:view/manage` e guarda cliente existente. Inventário indisponível dá 503 explícito; perfil guardado é apenas pretendido. |
| Recursos | PARCIAL / indisponível no runner | GET `/dashboard/resources`, cliente `/dashboard/client/resources` — `resources.py` | `resources:view/manage` e escopo de alojamento existente. Inventário indisponível dá 503; nenhum limite é aplicado ao fornecedor. |
| Activity | PARCIAL / indisponível no runner | GET `/dashboard/activity` — `activity_plugin` | Menu requer `admin:view`; o read port depende das tabelas de auditoria que o runner não prepara. Erro de tabela ausente dá 503 explícito. |
| Email | DESACTIVADO como serviço no runner | GET `/dashboard/email`, `/dashboard/client/email` — handler Maily existente | O handler existe, mas falta porta Core Maily explicitamente injectada; `MailyHostUnavailable` torna-se 503 explícito só no laboratório. Sem escrita/envio. |
| Ficheiros | DESACTIVADO como operação real | Rotas `file_manager.py` quando montadas | Handler de laboratório/exibição existente; operações reais indisponíveis. Não promovido a ação operacional no catálogo. |
| Bases de dados | PARCIAL / indisponível no runner | GET `/dashboard/databases`, `/dashboard/client/databases` — `databases.py` | Guards e metadados existentes; schema opcional ausente resulta em 503 explícito. `/dashboard/sql/` não está montada e responde 404. Escrita SQL continua bloqueada. |
| Support/Tickets | IMPLEMENTADO | GET `/dashboard/tickets`, `/dashboard/tickets/new`; POST `/dashboard/tickets` — `support.py` | View/manage; página HTTP sintética tem conteúdo. Sem manage, quick action não aparece e POST é 403. |
| Pesquisa | IMPLEMENTADA | HTML de `/dashboard/`; `static/preferences.js` | Reutiliza `dashboard_tools`, sem procurar dados de outras contas. O catálogo respeita contexto e revogação. |
| Pins/preferências | IMPLEMENTADOS | POST `/dashboard/quick-actions`; `core/dashboard_preferences.py` | CSRF Core; persistência `dashboard_pins` / `dashboard_pin_preferences`; filtros por utilizador, conta e acesso. |
| Ações rápidas | PARCIAIS | “Criar ticket” → `/dashboard/tickets/new`; pins → rota do catálogo | Criar ticket apenas com manage; não há acções para operações de alojamento/email/SQL. |
| Plugin ausente | IMPLEMENTADO fail-closed | GET `/dashboard/sql/` → 404 | Sem rota, sem link no catálogo. |
| Plugin desactivado | NÃO VERIFICADO | Sem fonte Core opcional descoberta como disabled no estado do runner | O runner modular selecciona os módulos legacy como enabled e não oferece configuração via entrypoint para descobrir/desactivar um plugin. Não se simulou um estado falso. |
| Rota/método inexistente | IMPLEMENTADO fail-closed | GET de rota desconhecida → 404; método não registado → 405 | Guardas das rotas existentes preservadas. |

## Alterações nesta entrega

- `core/dashboard_shell.py`: em `FLAREBO_LAB=1`, captura exclusivamente `sqlite3.OperationalError` de tabela ausente e `MailyHostUnavailable`, devolvendo página de estado indisponível com HTTP 503. Fora do laboratório, as excepções continuam a propagar-se.
- `templates/dashboard_unavailable.html`: estado neutro, PT/EN, sem detalhe interno ou acção executável, com retorno ao Dashboard.
- `tests/test_g45_admin_parity_http.py`: compara a página administrativa de clientes nos dois bootstraps reais; confirma páginas com dados e respostas explícitas para módulos indisponíveis; verifica rota de monitorização ausente e acesso cliente negado.
- O teste de comparação guarda/restaura um snapshot apenas da SQLite sintética partilhada pelo antigo runner legacy para impedir contaminação das suites seguintes.

## Testes HTTP e regressão

Comando executado no laboratório, `TEMP`/`TMP` sob `devdata`:

```powershell
$env:FLAREBO_LAB='1'
$env:FLAREBO_BOOTSTRAP='modular'
$env:PYTHONPATH="$PWD;$PWD\tests"
& 'C:\Users\Montas\Documents\47flare\panel\.venv\Scripts\python.exe' -m unittest `
  tests.test_g45_admin_parity_http `
  tests.test_g44_modular_http_parity `
  tests.test_dashboard_catalog `
  tests.test_dashboard_pins `
  tests.test_modular_dashboard_lab -v
```

Resultado: **44 testes passaram**. A cobertura inclui Superadmin, cliente, delegado, comparação legacy/modular de Clientes, respostas de páginas administrativas, pesquisa autorizada/revogação, pins, CSRF, ação Support, selecção, isolamento e rotas ausentes. O runner não permite provar plugin descoberto/desactivado, que permanece limitação documentada.

## Funcionalidades e dependências

Migradas nesta G45: estado indisponível local explícito para dependências ausentes; inventário HTTP de páginas administrativas reais; comparação representativa dos bootstraps; guards e URLs preservados.

Dependências legacy restantes: `legacy_dashboard_composition.py`; blueprints `clients.py`, `hosting.py`, `servers.py`, `databases.py`, `domain_manager.py`, `php_manager.py`, `resources.py`, `support.py`, `file_manager.py`; Activity plugin; handler Maily. O catálogo não replica a lógica dessas páginas.

Bloqueios: monitorização legacy continua acoplada a `auth.py` e não é montada no runner modular; schemas opcionais e porta Core Maily não são preparados pelo runner modular; plugin desactivado não é representável no entrypoint actual. Não foram activados backfills nem inicializadores de módulos.

## Instruções para Inter

- Manter o catálogo como única fonte de menu, pesquisa e pins; não acrescentar links admin fixos.
- Preservar o estado 503/404 no laboratório: não inicializar módulos opcionais ou contactar serviços apenas para tornar a navegação verde.
- Para avançar Activity, Maily, monitorização ou outro módulo, preparar no entrypoint de integração uma composição sintética explícita (schemas/ports fake) e conservar as mesmas guards. O plugin-disabled precisa de um caso do loader que descubra a fonte e não a active, coberto pelo entrypoint aprovado.
- Paridade integral de páginas e operações permanece NÃO VERIFICADA. Esta entrega não publicou nem fez push.
