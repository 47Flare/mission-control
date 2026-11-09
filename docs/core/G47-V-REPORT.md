# G47-V — Dashboard funcional e localização

## Base e entrega

- Base: `b4c6623bed18eb088c853282b6bdc628d2f58705`.
- Branch/worktree: `feature/g47-dashboard-functional` / `C:\Users\Montas\Documents\47flare\worktrees\integration-bo-g47-vega`.
- O ponto de partida já continha as entregas G45/G46 consolidadas. A branch estava limpa na base antes das alterações G47.
- Sem alterações a `auth.py`, `core/legacy_adapters.py`, OAuth/sessões, `legacy_dashboard_composition.py`, `core/legacy_modules/**`, comparadores, testes de Prism ou `docs/coordination/**`.

## Trabalho G47

- `templates/dashboard_modular.html`: o identificador de área no cabeçalho agora muda entre “Administração / Administration” e “Área de cliente / Client area”, usando o seletor PT/EN existente. Mantém a forma do texto PT compatível com o teste G44.
- `tests/test_g47_dashboard_routes_http.py`: testes HTTP pelo entrypoint `dev/run_local.py` e bootstrap modular.
- Não foi criada uma página administrativa fictícia. Não foi preciso alterar `tool_catalog.py`: o catálogo já filtra rotas sem GET e G46 unificou itens de plugins autorizados com menu, pesquisa, cartões e pins.

## Rotas e conteúdo verificados

- Todos os `href` internos `/dashboard...` renderizados para Superadmin têm uma regra GET correspondente na aplicação modular.
- Superadmin: `GET /dashboard/clients` devolve conteúdo sintético, incluindo “Conta A sintética”; `GET /dashboard/tickets` apresenta “Pedido sintético de teste”.
- Cliente e delegado: os links renderizados resolvem para rotas GET, e o Dashboard não mostra `/dashboard/clients`, `/dashboard/activity` nem o rótulo de Administração.
- `GET /dashboard/domains` e `GET /dashboard/incidents/<id sintético>` devolvem 404 e não são publicados na shell modular.
- O mapa de rotas confirmou que `/dashboard/client/history` e `/dashboard/client/incidents/<incident_id>` já existem no modular através dos handlers de cliente existentes; não foram substituídos.

## Diferenças removidas e restantes

- **Removida:** o papel Superadmin permanecia em português quando a preferência visual estava em inglês.
- **Verificada:** destinos internos mostrados no catálogo/menu têm handlers GET montados; páginas sem rota continuam ocultas.
- **Restante:** monitorização e detalhe administrativo de incidentes continuam legacy-only. Os handlers disponíveis estão em `auth.py`, consultam o monitor remoto por SSH e as rotas de alertas/destinatários podem alterar configuração. Essa lógica não pode ser portada dentro das fronteiras G47 nem exercitada sem serviços reais; por isso não foi exposta.
- **Restante:** várias páginas administrativas montadas devolvem 503 explícito no laboratório quando falta schema ou serviço sintético. A presença do link/handler não declara disponibilidade operacional.

## Testes

Ambiente sintético: `FLAREBO_LAB=1`, `FLAREBO_BOOTSTRAP=modular`, entrypoint `dev/run_local.py`.

- Novos testes G47: **3 passaram**.
- Regressão G47 + G46 + G45 + G44 + catálogo + pins + composição Core: **53 passaram, 0 falhas**.
- `git diff --check` passou.
- Sem dados reais, rede, serviços externos, credenciais ou operações operacionais.

## Limitações

Esta entrega não migra uma nova página administrativa: a única superfície ausente relevante no inventário, Monitorização/Incidentes, depende do handler SSH em `auth.py`, fora do âmbito e inseguro para reutilização direta. Para a migrar seria necessário um backend modular dedicado, com contrato de leitura, autorização e operações explícitas; tal alteração requer uma missão própria.
