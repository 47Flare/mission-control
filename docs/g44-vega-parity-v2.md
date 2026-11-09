# G44-V2 — Dashboard unificado: matriz e entrega Vega

## Ponto de partida e comparação

- Base: G44-V `0a92942` (`feature/g44-dashboard-parity`), filho directo de G43 `d17633d`.
- Runner exercitado: `dev/run_local.py`, com `FLAREBO_LAB=1` e `FLAREBO_BOOTSTRAP=modular`.
- Em G44-V, a shell modular já tinha landing page, catálogo filtrado, pesquisa global no browser, pins, preferências PT/EN/tema e ligação ao selector existente. A matriz anterior encontra-se em `docs/g44-vega-parity.md`.
- G44-V2 altera a navegação para ser gerada de um só `dashboard_tools` autorizado para superadmin, cliente e delegado; mostra o contexto de conta activo e o estado delegado; prova alternância, pins por contexto, acções Support e revogação via HTTP.
- Não há terceira shell nem handlers comerciais novos. A composição modular continua a montar a maior parte dos blueprints legacy existentes.

## Matriz funcional

`IMPLEMENTADA` significa disponível na composição modular sintética testada; não significa que a operação remota ou comercial esteja activa. As permissões finais continuam nos handlers/Core.

| Funcionalidade | Estado | URL / handler | Acesso e observações |
|---|---|---|---|
| Shell e overview | IMPLEMENTADA | `GET /dashboard/` — `core.dashboard_shell.dashboard_home` | Exige identidade Core; escolhe a apresentação Superadmin/Área de cliente. |
| Navegação principal | IMPLEMENTADA | HTML da shell — `templates/_nav.html` | Um só loop sobre catálogo `dashboard_tools`; ferramentas cliente já derivam de permissões/contexto efectivos; ferramentas admin exigem role admin. Plugins acrescentam menu apenas após autorização Core. |
| Pesquisa global | IMPLEMENTADA | HTML de `/dashboard/`; `static/preferences.js` | Filtra no browser somente os resultados de `dashboard_tools`. Não existe endpoint de pesquisa separado nem consulta a clientes alheios. |
| Catálogo | IMPLEMENTADO | `tool_catalog.visible_tools`; composição em `core/dashboard_shell.py` | Combina role, caminhos cliente autorizados e teste de rota GET montada. Estados inventory/partial não prometem operação. |
| Pins e defaults | IMPLEMENTADOS | `POST /dashboard/quick-actions` — `core_dashboard_quick_actions`; `core/dashboard_preferences.py` | CSRF Core, ferramenta tem de estar no catálogo efectivo; tabela existente `dashboard_pins`/`dashboard_pin_preferences`; principal, conta e acesso são parte do escopo. Defaults são calculados das primeiras ferramentas autorizadas até existir preferência. |
| Preferências tema/idioma | IMPLEMENTADAS | `GET /dashboard/preferences.js` — `core_dashboard_preferences_js` | Reutiliza `static/preferences.js` e persistência de browser existente. Sem nova store. |
| Conta e perfil | PARCIAL | `GET /dashboard/select-account` — `clients.select_account_page`; menu de conta em `_nav.html` | Shell mostra nome de conta/contexto delegado e liga à página existente. Perfil editável independente não existe nesta composição. |
| Alterar contexto | IMPLEMENTADA | `POST /dashboard/select-account` — `clients.select_account` | Revalida contexto permitido e CSRF; actualiza a sessão pelo handler existente. Catálogo e pins voltam a ser calculados no pedido seguinte para novo contexto. |
| Clientes/permissões (admin) | IMPLEMENTADA via legado | `GET /dashboard/clients`, `GET /dashboard/clients/<client_id>` — `clients.py`; mutações POST no mesmo módulo | Superadmin; backend valida gestão, CSRF, associação, permissão individual e delegação. Não duplicado na UI modular. |
| Alojamentos | IMPLEMENTADA via legado | `GET /dashboard/hosting`, `/dashboard/hosting/<ident>`; cliente `/dashboard/client/hosting` e detalhe | `hosting.py`; cliente limitado às associações/capacidades actuais. Testes G44 desta missão validam destino do catálogo, não cada variante de recurso. |
| Domínios | PARCIAL | `GET /dashboard/domain-config`; cliente `/dashboard/client/domains`; monitor `/dashboard/domains` | `domain_manager.py`/`auth.py`; páginas mantidas. Aplicação de DNS/certificados não é activada pela shell. |
| Servidores | IMPLEMENTADA via legado | `GET /dashboard/servers`; cliente `/dashboard/client/servers` | `servers.py`; permissões de inventário actuais. Sincronização POST não é acção rápida. |
| PHP | IMPLEMENTADA via legado | `GET /dashboard/php`, `/dashboard/php/<ident>`; variante cliente | `php_manager.py`; configurações pretendidas no painel, sem aplicar servidor. |
| Recursos | IMPLEMENTADA via legado | `GET /dashboard/resources`; cliente `/dashboard/client/resources` | `resources.py`; conforme associação e permissão backend. |
| Email | IMPLEMENTADA via legado | `GET /dashboard/email`, `/dashboard/client/email` | Handler Maily legacy montado no runner. Inventário/estados não autorizam escrita real; operações activas continuam dependentes do adaptador/guardas existentes. |
| Ficheiros | DESACTIVADOS como operação real | `/dashboard/files` e rotas cliente quando montadas | `file_manager.py`/laboratório; capacidades reais bloqueadas. Não consta como ferramenta operacional no catálogo. |
| Bases de dados | PARCIAL | `GET /dashboard/databases`, cliente `/dashboard/client/databases` | `databases.py`; inventário/metadata existentes. SQL operacional indisponível nesta composição; `/dashboard/sql/` responde 404. |
| Support/Tickets | IMPLEMENTADO | `GET /dashboard/tickets`, `/new`; `POST /dashboard/tickets`; handlers em `support.py` sob manager Core | View/manage separados; ticket sintético criado por HTTP com manage; delegado sem manage não vê/cria; revogação retira catálogo e nega endpoint. |
| Activity | IMPLEMENTADA via plugin legacy | `GET /dashboard/activity` — plugin `legacy-activity` | Superadmin pelo menu autorizado; detalhes de permissão/auditoria permanecem no handler existente. |
| Incidentes/monitorização | PARCIAL | `GET /dashboard/domains`, `/dashboard/incidents/<id>`; cliente `/dashboard/client/history` | Reutiliza handlers existentes. Monitorização e dados apresentados não demonstram estado operacional actual do fornecedor. |
| Plugin ausente | IMPLEMENTADO fail-closed | Ex.: `GET /dashboard/sql/` | SQL-eler não é descoberto pelo runner seleccionado; não aparece como destino e responde 404. |
| Plugin descoberto mas desactivado | NÃO VERIFICADO | Sem caso no estado do runner | O runner actual marca os módulos legacy seleccionados como enabled e não descobre plugins Core opcionais; não se altera o runner para fabricar esta prova. |
| Endpoint inexistente/método | IMPLEMENTADO fail-closed | URL inexistente → 404; método não registado → 405 | Testados HTTP; menu/catalog não cria destinos por inferência. |

## Acções rápidas e contexto

- “Criar ticket” só é mostrado quando o handler existe e o contexto tem `manage`; o POST chama o `support.ticket_create` existente. Não há acções de operação de alojamento/email/SQL fabricadas.
- Pins são destinos; o POST de pin valida CSRF e autorização no catálogo recalculado para a identidade/contexto actual. Ocultar um botão não é a barreira de segurança.
- O selector só usa `clients.user_contexts`/`set_user_context`; IDs manipulados são recusados. Na troca, a navegação/pesquisa/pins reflectem as permissões do contexto no pedido seguinte. A revogação volta a ser validada no backend, sem confiar no HTML anterior.

## Testes e métrica

Novo em V2: nove métodos de teste HTTP em `tests/test_g44_modular_http_parity.py`, executando `runpy` sobre `dev/run_local.py` com `FLAREBO_BOOTSTRAP=modular`. Cobrem:

1. Superadmin e menu/catálogo activos; cliente sem ferramentas admin.
2. Pesquisa autorizada e remoção após revogação.
3. Pins default, pin/unpin, CSRF inválido/válido e negação para destino não autorizado.
4. Preferências isoladas entre clientes e entre contexto directo/delegado do mesmo utilizador.
5. Selecção HTTP válida, IDs não autorizados, menu/contexto depois da troca.
6. Delegado view-only sem quick action de criação; ticket recusado sem `manage`.
7. Criação de ticket sintético com `manage` e leitura posterior pelo Superadmin.
8. Revogação de delegação aplicada a endpoint e catálogo.
9. Plugin ausente (404), endpoint inexistente (404), método inválido (405), sessão anónima (401).

Validação agregada: **39 testes passaram** em `test_g44_modular_http_parity`, `test_dashboard_catalog`, `test_dashboard_pins` e `test_modular_dashboard_lab`. `git diff --check` também passou antes do commit. Uma primeira execução conjunta falhou porque `%TEMP%` estava fora da sandbox; repetida com `%TEMP%` e `%TMP%` sob `devdata`, passou. O runtime usado foi a venv local já existente do checkout base; não foram instaladas dependências nem usados dados reais.

| Métrica | G44-V | G44-V2 |
|---|---:|---:|
| Métodos HTTP dedicados de paridade | 6 | 9 |
| Testes de regressão executados (incl. suites existentes) | 6 | 39 |
| Menus principais independentes | 2 (admin/client) | 1 (catálogo autorizado comum) |
| Teste de criação Support com permissão `manage` | Não | Sim |
| Teste de isolamento entre clientes e contextos | Parcial | Sim |
| Prova de plugin descoberto/desactivado | Não | Não disponível no runner |

## Dependências e limites

- Dependências legacy restantes: `legacy_dashboard_composition.py`, blueprints de `clients.py`, `hosting.py`, `servers.py`, `databases.py`, `email_manager.py`/Maily, PHP, resources, domain manager, file manager, `support.py` e plugin activity. A shell é comum, mas a maior parte das páginas ainda é legacy apresentada dentro da mesma aplicação.
- A shell não substitui guards nem migra handlers. O runner sintético inicializa esquemas e backfills de laboratório conforme a sua configuração existente; esta missão não activou backfills adicionais.
- Pesquisa é por catálogo HTML, com filtro local. Não foi implementada pesquisa sobre registos de clientes/alojamentos: isso exigiria uma API/contrato de resultados com autorização por recurso no backend.
- Plugins “disabled” não são verificáveis sem uma composição que os descubra e não os active. Para Inter: integrar uma fixture/configuração sintética que prove o estado disabled no entrypoint aprovado, ou documentar a matriz de módulos/estados fornecida pelo loader; não deduzir estado disabled da ausência de rota.
- Cobertura de páginas é por catálogo, autorização existente e regressões alvo; não é comparação exaustiva de cada formulário/rota do Dashboard legado. Paridade total continua NÃO VERIFICADA.

## Commits e integração para Inter

- G44-V preservado: `0a92942` — `G44-V: improve modular dashboard parity`.
- G44-V2: commit local adicional nesta branch após revisão.
- Ficheiros V2: `templates/_nav.html`, `templates/dashboard_modular.html`, `tests/test_g44_modular_http_parity.py`, `docs/g44-vega-parity-v2.md`.
- Integração: manter o catálogo `dashboard_tools` como fonte única de menus e pesquisa; conservar a montagem/guards dos módulos existentes; não promover a cobertura do plugin disabled a facto até haver teste pelo entrypoint real. Não houve push, merge, deploy ou contacto com serviços reais.
