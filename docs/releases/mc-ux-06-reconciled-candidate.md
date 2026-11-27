# MC-UX-06 — candidata reconciliada sobre o Core activo

**Estado:** preparada localmente; não publicada no CT 47000.
**Branch de integração:** `feature/mc-ux-deploy-01`.
**Baseline Core:** release `atlas-mc-core-baseline-01-7e85f93`, fonte `7e85f93c506d52548513c8f3a0a5f238759aa6c0`.
**UX de origem:** `feature/mc-ux-06`, commit `423128f5074dd445c146c8b0a674e4cf6b5600a6`.

## Método de reconciliação

Aplicou-se apenas a alteração UX-06 à nova baseline Atlas `7e85f93`. Os sete templates da baseline coincidem com os da release activa segundo SHA-256; `dashboard_modular.html` foi a única divergência ao aplicar o patch, devido ao CSS da baseline. A resolução mantém o Dashboard/Shell, hub, pesquisa e dock da baseline, adiciona o painel de atalhos UX-06 com verificação de disponibilidade de rota e conserva o espaçamento mobile.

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

Parsing Jinja dos sete templates e `pytest tests/test_mc_ux_04_admin_copy.py` passaram (15 testes), incluindo renderização Superadmin/cliente dos atalhos e preservação de dock/pesquisa. A suite completa tem regressões/limitações de sandbox previamente observadas; qualquer execução deve registar os resultados sem atribuir falhas não relacionadas a esta candidata.

O preview sintético do Dashboard foi verificado a 1280×720, sem overflow horizontal. Não foi possível emular viewport mobile nem executar QA autenticado das sete páginas nesta fase. A promoção deve seguir o processo Core registado em `atlas-mc-core-baseline-01-7e85f93.md`: clonar a release activa, sobrepor apenas templates reconciliados, executar preflight e validar a promoção/rollback; o instalador de plugins não se aplica.
