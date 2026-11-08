# G33-I — Desacoplamento laboratorial do Dashboard

## Resultado

G33 demonstra uma composição modular laboratorial coerente para Support/Tickets, preservando o bootstrap legado como caminho predefinido. **Não demonstra migração completa do Dashboard nem paridade com a publicação.** A aplicação publicada e `auth.py` não foram alterados.

Base: `cb558e1a790f26f222295621cd7623bf3b9f262e` (`integration/bo-g4`).

## Mudanças

- `core/plugins.py`: capacidades por allowlist da fonte, snapshot imutável dos mapas e políticas por endpoint/método; política ausente falha fechada. CSRF mutável mantém precedência sobre autorização. Composição valida todas as rotas antes dos hooks `initialize`; em falha fatal, a factory não devolve a app parcial e tenta `shutdown` best-effort.
- `core/plugin_sources.py`: bundles restritos a cada plugin; preparação Maily fica adiada para não correr inicialização de schema automaticamente no arranque.
- `core/csrf.py`, `core/app.py`: CSRF host configurável e injeção de templates/protector, mantendo defaults Core existentes.
- `plugins/sql_eler/plugin.py`: consumo do bundle SQL compatível com `Mapping` read-only usado pelo isolamento Core.
- `core/dashboard_lab.py`: adapter exclusivamente laboratorial que reutiliza `clients.py`/`support.py` e a sessão Flask assinada existente, sem importar `auth.py` nem executar inicializadores.
- `dev/run_local.py`: `FLAREBO_BOOTSTRAP=legacy|modular`; default `legacy`. Modular monta somente Support/Tickets pelo Core. Fixtures continuam sintéticas e as proteções de rede/processos do runner são guards de processo, não sandbox do sistema operativo.
- `docs/core/PLUGIN_CONTRACT_V1.md`, `docs/core/DEPENDENCY_MAP.md`: contrato granular, capacidades, lifecycle e acoplamentos atuais.

## Responsabilidades ainda em `auth.py`

**Confirmado por inspeção:** application factory e configuração; sessão, OAuth e callbacks; registo de blueprints; filtros/contexto de templates e navegação; configuração global; inicialização de `clients`, hosting, servers, databases, Email, Settings, Filer, Support e restantes módulos; monitorização e algumas rotas/integrações. Identidade, associações, delegações, revogações e permissões são maioritariamente implementadas em `clients.py` e consumidas pelo bootstrap. Support tem política adicional própria em `support.py`.

G33 não extrai nem duplica autenticação. O adapter modular consulta a identidade/contexto já assinados e encaminha autorização para as regras existentes. OAuth, transições de sessão e rotação CSRF não foram migrados.

## Matriz de paridade

| Área | Dashboard legado local | Composição modular laboratorial G33 | Publicado |
|---|---|---|---|
| Support/Tickets | Presente; handlers existentes | **Migrado para montagem Core** através do mesmo blueprint; autorização específica preservada; CSRF central acrescentado | Estado funcional atual **não verificado nesta missão** |
| Sessão/identidade | Sessões assinadas e `clients.py` | Reutiliza a sessão e fontes de identidade existentes; teste sintético de sessão Superadmin | **Não verificado** |
| OAuth | Presente no bootstrap; fixture substitui fornecedor | Não migrado; fixture local fornece entrada sintética e callback recusado | **Não verificado** |
| Clientes, delegações, revogações | Rotas e serviços legados | Não montados nesta composição; autorização Support delega para as regras existentes | **Não verificado** |
| Email/Maily | Registo legado e gates próprios | Não incluído na composição G33; nenhuma operação real ativada | **Não verificado** |
| Filer, SQL-Eler, Ticker | Rotas/serviços legado ou laboratoriais separados | Não montados nesta composição | **Não verificado** |
| Bootstrap publicado | Não aplicável | Não alterado; seleção modular só no runner local | Sem comparação remota nesta missão |

O teste local confirma GET de Tickets autenticado e que POST mutável sem token é recusado antes do handler. O token válido prossegue para o handler existente. Os testes de regressão legados da suite continuam a cobrir permissões, delegação/revogação e isolamento, mas não estabelecem que todo esse comportamento foi migrado para uma app modular.

## Segurança e limites

- Capacidades são isoladas por contrato e mapa imutável; plugins continuam no mesmo processo Python e não ficam protegidos contra código hostil/reflection.
- Rotas sem política são rejeitadas; CSRF não pode ser contornado por política de autorização.
- Flask não tem rollback universal de blueprints. A segurança do staging é que a factory cria app nova e nunca a devolve em falha; efeitos externos de hooks não são reversíveis automaticamente.
- Nenhuma migration, rede externa, serviço, CT ou credencial real foi usada nesta composição.
- Filer operacional/DynamicReader/escrita, Maily/Stalwart/diagnóstico, SQL provider operacional/MariaDB e Ticker workers/transporte permanecem desligados por omissão.
- C7.1-F2 não foi alterado nesta missão; a suite valida regressões sintéticas existentes, sem equivalência com publicação.
- Relatório independente Seth G32-A separado: **não localizado como artefacto** nesta worktree; foram usados o diagnóstico G33 fornecido e o relatório G32-I local.

## Próxima fase recomendada

1. Revisão independente Seth desta alteração ao contrato de políticas, da allowlist de capacidades e do ciclo fatal de composição.
2. Inventário de endpoints/métodos e consumidores do Dashboard atual.
3. Adapter separado de sessão/OAuth/CSRF com fixtures de compatibilidade antes de alterar qualquer bootstrap.
4. Migração incremental de blueprints e testes comparativos de sessão, autorização, delegação, revogação, CSRF e isolamento entre contas.
5. Comparação da candidata com a publicação só após evidência autorizada; G33 não é autorização de publicação.

## Validação

- Suite `dev/test.ps1`: **552 executados, 535 aprovados, 17 ignorados, 0 falhas**. Os ignorados incluem 10 casos dependentes do harness Linux Filer e 7 testes Email antigos suspensos; não são contabilizados como aprovados.
- Testes dirigidos Core + catálogo + composição modular: **36 aprovados**.
- Smoke runner `FLAREBO_BOOTSTRAP=modular`: `auth.py` não aparece em `sys.modules`; health 200; sessões sintéticas Superadmin e cliente obtiveram Tickets 200; só `legacy-support` ativo, restantes plugins desativados.
- Smoke runner `FLAREBO_BOOTSTRAP=legacy`: Email e Tickets continuam registados; o bootstrap legado é o default.
- `git diff --check`: sem erros.
- Sem rede, CTs ou serviços reais. A validação Linux do Filer continua pendente.
