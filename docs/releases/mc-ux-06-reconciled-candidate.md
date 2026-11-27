# MC-UX-06 — candidata reconciliada sobre o Core activo

**Estado:** preparada localmente; não publicada no CT 47000.
**Branch:** `feature/mc-ux-06`.
**Baseline Core:** release `atlas-mc-devops-lock-e1213a4`, fonte `e1213a4894dd25edc2b359c26059095d08688a2d`.
**UX de origem:** `feature/mc-ux-04`, commit `3e1370970d14aceded24361e8f0f3bc946705e75` (árvore igual ao commit remoto `1d202b9c93a1d14febf6bee2a882164745d64a1e`).

## Método de reconciliação

Aplicou-se apenas o commit UX-04 `57acc21` à baseline Core activa. Seis templates aplicaram sem conflito textual; `dashboard_modular.html` tinha uma divergência posterior no espaçamento mobile e no hub de ferramentas. A resolução mantém o dashboard/hub e o dock da baseline, adiciona o painel de atalhos UX-04 com verificação de disponibilidade de rota e reserva o espaço mobile necessário para o dock.

Os templates completos da branch UX-04 não foram copiados. Permanecem os formulários, estados, scripts de idioma, CSP, navegação e markup posteriores presentes na baseline Core. Não houve alteração a autenticação, Gateway, Plugin Manager, contratos, backend ou plugins.

## Ficheiros da candidata

- `templates/dashboard_modular.html` — atalhos administrativos Superadmin para Clientes, Contas, Pacotes e Serviços, preservando o hub e navegação existentes.
- `templates/core_administration.html` — clarificação de terminologia administrativa.
- `templates/core_customers.html` — orientação no fluxo de criação de cliente.
- `templates/core_packages.html` — explicação de oferta, permissões e limites técnicos avançados.
- `templates/core_services.html` — clarificação da associação e do seu alcance.
- `templates/core_account_infrastructure.html` — linguagem centrada nos recursos da conta.
- `templates/resources.html` — estados, limites pretendidos e utilização legível em GiB.
- `tests/test_mc_ux_04_admin_copy.py` — parsing Jinja e invariantes de formulários/rotas; inclui testes do âmbito dos atalhos e preservação do hub.
- `docs/releases/mc-ux-04-admin-journey.md` — demonstração do percurso e lacunas funcionais do Core.

## Validação

Verificar Jinja com o parser e executar `pytest tests/test_mc_ux_04_admin_copy.py` e testes de navegação específicos antes de integrar na nova baseline. A suite completa tem regressões/limitações de sandbox previamente observadas; qualquer execução deve registar os resultados sem atribuir falhas não relacionadas a esta candidata.

QA visual autenticado desktop/mobile está pendente. A promoção para o CT 47000 não faz parte desta candidata e não deve ocorrer enquanto o Atlas estiver a modificar o Core.
