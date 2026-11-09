# G48-V — Dashboard/UI: navegação de domínios e incidentes

## Estado da branch

- Base: `4b6bfd8f23b9b9b1a668147c80f5a6f3d2a34cc9`.
- Branch/worktree: `feature/g48-dashboard-functions` / `C:\Users\Montas\Documents\47flare\worktrees\integration-bo-g48-vega`.
- HEAD e worktree estavam limpos na base ao iniciar.
- Não encontrei um ficheiro G6 aplicável na worktree. Consultei as instruções comuns e o `AGENTS.md` desta worktree.

## Inventário funcional

- A shell (`core/dashboard_shell.py`) obtém links de cliente através de `clients.client_module_links`, e de Superadmin através de `tool_catalog.visible_tools`. A disponibilidade de rota GET é verificada antes de mostrar um link. Menus de plugins passam pela autorização Core existente antes de entrarem no catálogo.
- Menu, pesquisa, cartões e pins partilham `dashboard_tools`; a navegação já não precisa de uma lista paralela de monitorização.
- `/dashboard/domain-config` é a interface existente de configuração pretendida de domínios. Usa `domain_manager.py` e mantém as guardas atuais; não é a página de estado/monitorização.
- `/dashboard/domains` e `/dashboard/incidents/<id>` não estão montados no bootstrap modular. Os handlers legacy estão em `auth.py`: a leitura chama `monitor_command` por SSH; alertas e destinatários têm operações POST mutáveis. Não foram expostos nem reutilizados.
- O portal cliente contém `/dashboard/client/history` e `/dashboard/client/incidents/<id>`, mas os handlers existentes consultam `MONITOR_COMMAND` em vez de uma factory/port segura injetada. Não alterei esses módulos nem construí outra implementação de monitorização.
- A worktree Nexus G48 está na mesma base e contém um diff local ainda não commitado para uma port de leitura. Como não há SHA/contrato publicado e o diff pode mudar, não o tratei como contrato consumível. Os templates legacy também contêm formulários mutáveis ou detalhe técnico e não foram reutilizados.

## Alterações desta frente

- `tests/test_g48_dashboard_routes_http.py` acrescenta verificações HTTP no runner modular: a configuração de domínios continua no catálogo, os links publicados resolvem para GET e as rotas administrativas legacy de domínios/incidentes permanecem ocultas e 404. Confirma ainda que o cliente sem recursos monitorizados não recebe links dessas páginas.
- Não houve alterações a handlers, autorização, catálogo, templates, sessão, OAuth, comparador ou documentação de coordenação. Não foi criada uma página fictícia enquanto o contrato Nexus não existe.

## Validação

Execução sintética com `FLAREBO_LAB=1`, `FLAREBO_BOOTSTRAP=modular` e entrypoint `dev/run_local.py`.

- Testes G48: **2 passaram**.
- Regressão G48 + G47 + catálogo + pins + composição modular: **36 passaram, 0 falhas**.
- `git diff --check` passou.
- Sem serviços externos, provider real, credenciais ou dados reais.

## Bloqueio e próximo passo

A experiência modular ainda não inclui monitorização/incidentes administrativos. Para avançar, Nexus tem de publicar uma factory/port de leitura sintética, com autorização e contratos de dados definidos. Depois, Vega pode ligar apenas esse contrato à navegação/catálogo e preparar a apresentação PT/EN com estado indisponível explícito, sem alertas/recipients mutáveis.
