# G47-P — Matriz de paridade e validação HTTP

## Identificação e proveniência

- **Branch/worktree:** `feature/g47-parity` / `C:\Users\Montas\Documents\47flare\worktrees\integration-bo-g47-prism`
- **Base solicitada:** `b4c6623bed18eb088c853282b6bdc628d2f58705`
- **Base G46 de código comparada:** `55fd1baa375cfc27dbba5ad985cc36f9c4114b78`, conforme `G46-I-REPORT.md`; a worktree da missão começou em `b4c6623` (commit documental posterior).
- **Referência de dependências:** `docs/core/DEPENDENCY_MAP.md` na base acima.
- **Evidência estrutural:** snapshots `legacy` e `modular` produzidos pelo runner local sintético e comparados nesta base, sem serviços externos.

O comparador observa o mapa Flask e as políticas que o Plugin Manager expõe. Um delta de endpoint não demonstra, por si só, que o conteúdo HTTP diverge; ausência de delta de policy também não demonstra que todos os handlers legacy aplicam regras equivalentes.

## Resultado da matriz de 58 diferenças

| Classe | Pares caminho/método | Interpretação e exemplos |
|---|---:|---|
| `intentional_endpoint_alias` | 6 | O caminho permanece igual e muda o nome interno do endpoint: `/dashboard/` e `/dashboard/preferences.js`, cada um com GET, HEAD e OPTIONS. A diferença estrutural não indica falta de URL. |
| `authorization_divergence` | 2 | `/dashboard/quick-actions`: POST e OPTIONS. O endpoint muda; por HTTP, token CSRF inválido resulta em 403 no legacy e 400 no modular. Ambos recusam a ação. |
| `lab_auth_substitution` | 2 | `/dashboard/logout`: POST e OPTIONS. O runner modular liga o logout sintético; não prova migração do ciclo operacional de sessão. |
| `auth_migration_gap` | 12 | Quatro URLs legacy ausentes com GET, HEAD e OPTIONS: `/dashboard/login`, `/dashboard/login/google`, `/dashboard/client/login` e `/dashboard/client/login/google`. A autenticação/OAuth operacional não foi validada. |
| `missing_feature` | 10 | Domínios: GET/HEAD/OPTIONS em `/dashboard/domains`; POST/OPTIONS em `/dashboard/domains/alerts` e `/dashboard/domains/recipients`. Incidentes: GET/HEAD/OPTIONS em `/dashboard/incidents/<incident_id>`. O modular devolve 404 para os exemplos de leitura testados. |
| `harness_dependency` | 20 | Rotas auxiliares exclusivas do runner modular: `/__lab/callback` e `/__lab/login/<fixture_id>` (GET/HEAD/OPTIONS); `/auth/session/renew` (POST/OPTIONS); `/client/login`, `/core/health`, `/login` e `/preferences.js` (GET/HEAD/OPTIONS). Não são prova de equivalência com rotas legacy. |
| `modular_shell_asset` | 6 | `/dashboard/brand.svg` e `/dashboard/superadmin-autofill-guard.js` (GET/HEAD/OPTIONS). São assets explícitos do shell modular; a composição legacy não os publica nestes caminhos. |
| **Total observado** | **58** | Classificação estrutural sem exigir contagem igual entre composições. |

O mecanismo também classifica rotas não mapeadas como `not_verified`; um teste confirma esse fallback. Na matriz desta comparação canónica, todas as 58 diferenças receberam uma classificação explícita. Os testes HTTP montam adicionalmente seis rotas de fixture (`/__fixture/<role>` e `/favicon.svg`, incluindo HEAD/OPTIONS); classificam-se como dependências de harness, não como funcionalidades do produto.

## Evidência HTTP sintética

O teste novo `tests/test_g47_parity_matrix.py` monta os dois bootstraps com identidades e dados artificiais:

- GET de `/dashboard/clients`: Superadmin recebe conteúdo com a conta sintética correspondente em ambos os bootstraps; cliente recebe 403 em ambos.
- GET de `/dashboard/domains` e de um incidente sintético: legacy apresenta conteúdo de fixture; modular responde 404. Isto confirma a falta dessas rotas na composição modular local.
- GET de `/dashboard/hosting`: legacy apresenta inventário sintético; modular responde 503 bilingue explícito (`Interface indisponível`) porque o laboratório modular não inicializa os schemas/ports legacy. Este 503 descreve a dependência do laboratório, não o estado de um fornecedor real.
- POST de `/dashboard/quick-actions`: CSRF inválido é recusado em ambos (403 legacy, 400 modular); pin válido por Superadmin redireciona com 303 em ambos; cliente que tenta afixar `/dashboard/clients` recebe 403 em ambos.

**Leitura de autorização:** a comparação estrutural reporta zero diferenças na lista de policies associadas ao Plugin Manager, mas essa lista não representa todas as verificações internas dos handlers legacy. Os testes acima verificam alguns casos de conteúdo e autorização; não cobrem todas as rotas nem todas as combinações de membership, delegação e permissões. A diferença 403/400 em CSRF é uma divergência observada de resposta, com negação mantida nos casos testados.

## Repetição

Com as dependências de desenvolvimento instaladas e a partir da raiz desta worktree, gerar snapshots e comparação:

```powershell
$env:FLAREBO_LAB = '1'
.\dev\compare-compositions.ps1 -OutputDirectory 'devdata\g47-composition-parity'
.\.venv\Scripts\python.exe -I dev\compare_compositions.py `
  devdata\g47-composition-parity\legacy.json `
  devdata\g47-composition-parity\modular.json `
  --output devdata\g47-composition-parity\comparison.json `
  --matrix-output devdata\g47-composition-parity\matrix.md --quiet
```

Executar os testes focados:

```powershell
$env:FLAREBO_LAB = '1'
$env:FLAREBO_LAB_ROOT = (Resolve-Path devdata).Path
$env:TEMP = $env:FLAREBO_LAB_ROOT
$env:TMP = $env:TEMP
$env:PYTHONPATH = "$PWD;$PWD\tests"
.\.venv\Scripts\python.exe -m unittest `
  test_composition_parity test_g45_admin_parity_http test_g47_parity_matrix -v
```

Em G47, os testes foram executados com o Python 3.12 e as dependências do ambiente virtual da worktree local G46 (`integration-bo-g46-inter`), pois a criação do `.venv` próprio não concluiu `ensurepip`. O código testado e os fixtures pertencem à worktree G47; o ambiente partilhado serviu apenas como runtime/dependências.

## Limites e trabalho pendente

- Os testes usam o runner local, SQLite descartável e identidades artificiais; não contactam Google, SSH, monitorização externa, CTs, Stalwart ou MariaDB.
- `/dashboard/login*`, OAuth, renovação e revogação operacional de sessões continuam sem equivalência demonstrada. Os endpoints `__lab` demonstram apenas o harness sintético.
- Domínios, alertas, destinatários e incidentes ainda não têm substituto na composição modular testada. Os handlers legacy de monitorização dependem de integração externa; esta validação não os executa.
- Os 503 de Hosting e de outras interfaces no laboratório indicam schemas/ports não montados. Não se inferiu indisponibilidade operacional a partir desses códigos.
- A matriz identifica diferenças e evidência observada; não é parecer de auditoria independente nem autorização de substituição ou publicação.
- Os 10 testes Linux do Filer e 7 testes de Email legacy registados como ignorados na evidência G46 não foram reexecutados por esta missão.

## Ficheiros e commits

Âmbito alterado: `core/composition_parity.py`, `dev/compare_compositions.py`, `tests/test_g47_parity_matrix.py` e este relatório. Nenhum handler legacy, autenticação, shell, template ou documento de coordenação foi alterado.

**Commit local de código/testes:** `a84f61bddc7d0c92800e0cb6480d6e43183e04d5` (`Add G47 route parity matrix and HTTP evidence`). O relatório é gravado num commit local subsequente; o respetivo SHA e o HEAD final são comunicados na entrega. Sem push, publicação ou acesso a serviços externos.

## Matriz caminho/método completa

Gerada a partir dos snapshots G46 de referência pelo `--matrix-output` do comparador:

| Class | Method | Path | Legacy endpoints | Modular endpoints | Reason |
|---|---|---|---|---|---|
| harness_dependency | GET | /__lab/callback | — | core_lab_oauth_callback | Modular-only laboratory/helper route; it is not an equivalent legacy Dashboard route. |
| harness_dependency | HEAD | /__lab/callback | — | core_lab_oauth_callback | Modular-only laboratory/helper route; it is not an equivalent legacy Dashboard route. |
| harness_dependency | OPTIONS | /__lab/callback | — | core_lab_oauth_callback | Modular-only laboratory/helper route; it is not an equivalent legacy Dashboard route. |
| harness_dependency | GET | /__lab/login/<fixture_id> | — | core_lab_oauth_start | Modular-only laboratory/helper route; it is not an equivalent legacy Dashboard route. |
| harness_dependency | HEAD | /__lab/login/<fixture_id> | — | core_lab_oauth_start | Modular-only laboratory/helper route; it is not an equivalent legacy Dashboard route. |
| harness_dependency | OPTIONS | /__lab/login/<fixture_id> | — | core_lab_oauth_start | Modular-only laboratory/helper route; it is not an equivalent legacy Dashboard route. |
| harness_dependency | OPTIONS | /auth/session/renew | — | core_lab_session_renew | Modular-only laboratory/helper route; it is not an equivalent legacy Dashboard route. |
| harness_dependency | POST | /auth/session/renew | — | core_lab_session_renew | Modular-only laboratory/helper route; it is not an equivalent legacy Dashboard route. |
| harness_dependency | GET | /client/login | — | client_login | Modular-only laboratory/helper route; it is not an equivalent legacy Dashboard route. |
| harness_dependency | HEAD | /client/login | — | client_login | Modular-only laboratory/helper route; it is not an equivalent legacy Dashboard route. |
| harness_dependency | OPTIONS | /client/login | — | client_login | Modular-only laboratory/helper route; it is not an equivalent legacy Dashboard route. |
| harness_dependency | GET | /core/health | — | core_health | Modular-only laboratory/helper route; it is not an equivalent legacy Dashboard route. |
| harness_dependency | HEAD | /core/health | — | core_health | Modular-only laboratory/helper route; it is not an equivalent legacy Dashboard route. |
| harness_dependency | OPTIONS | /core/health | — | core_health | Modular-only laboratory/helper route; it is not an equivalent legacy Dashboard route. |
| intentional_endpoint_alias | GET | /dashboard/ | dashboard | core_dashboard_home | Same landing URL; endpoint name differs between compositions. |
| intentional_endpoint_alias | HEAD | /dashboard/ | dashboard | core_dashboard_home | Same landing URL; endpoint name differs between compositions. |
| intentional_endpoint_alias | OPTIONS | /dashboard/ | dashboard | core_dashboard_home | Same landing URL; endpoint name differs between compositions. |
| auth_migration_gap | GET | /dashboard/client/login | client_login | — | Legacy client login route has no same-path modular route. |
| auth_migration_gap | HEAD | /dashboard/client/login | client_login | — | Legacy client login route has no same-path modular route. |
| auth_migration_gap | OPTIONS | /dashboard/client/login | client_login | — | Legacy client login route has no same-path modular route. |
| auth_migration_gap | GET | /dashboard/client/login/google | client_google_login | — | Legacy client Google login route has no same-path modular route. |
| auth_migration_gap | HEAD | /dashboard/client/login/google | client_google_login | — | Legacy client Google login route has no same-path modular route. |
| auth_migration_gap | OPTIONS | /dashboard/client/login/google | client_google_login | — | Legacy client Google login route has no same-path modular route. |
| missing_feature | GET | /dashboard/domains | domains | — | Legacy monitoring overview is not mounted by the modular composition. |
| missing_feature | HEAD | /dashboard/domains | domains | — | Legacy monitoring overview is not mounted by the modular composition. |
| missing_feature | OPTIONS | /dashboard/domains | domains | — | Legacy monitoring overview is not mounted by the modular composition. |
| missing_feature | OPTIONS | /dashboard/domains/alerts | domain_alerts | — | Legacy alert-management action is not mounted by the modular composition. |
| missing_feature | POST | /dashboard/domains/alerts | domain_alerts | — | Legacy alert-management action is not mounted by the modular composition. |
| missing_feature | OPTIONS | /dashboard/domains/recipients | domain_recipients | — | Legacy notification-recipient action is not mounted by the modular composition. |
| missing_feature | POST | /dashboard/domains/recipients | domain_recipients | — | Legacy notification-recipient action is not mounted by the modular composition. |
| missing_feature | GET | /dashboard/incidents/<incident_id> | incident | — | Legacy incident detail is not mounted by the modular composition. |
| missing_feature | HEAD | /dashboard/incidents/<incident_id> | incident | — | Legacy incident detail is not mounted by the modular composition. |
| missing_feature | OPTIONS | /dashboard/incidents/<incident_id> | incident | — | Legacy incident detail is not mounted by the modular composition. |
| auth_migration_gap | GET | /dashboard/login | login | — | Legacy admin login route has no same-path modular route; real OAuth is not migrated. |
| auth_migration_gap | HEAD | /dashboard/login | login | — | Legacy admin login route has no same-path modular route; real OAuth is not migrated. |
| auth_migration_gap | OPTIONS | /dashboard/login | login | — | Legacy admin login route has no same-path modular route; real OAuth is not migrated. |
| auth_migration_gap | GET | /dashboard/login/google | google_login | — | Legacy Google login route has no same-path modular route; provider flow is unverified. |
| auth_migration_gap | HEAD | /dashboard/login/google | google_login | — | Legacy Google login route has no same-path modular route; provider flow is unverified. |
| auth_migration_gap | OPTIONS | /dashboard/login/google | google_login | — | Legacy Google login route has no same-path modular route; provider flow is unverified. |
| lab_auth_substitution | OPTIONS | /dashboard/logout | logout | core_lab_logout | The modular runner substitutes its synthetic lifecycle for legacy logout. |
| lab_auth_substitution | POST | /dashboard/logout | logout | core_lab_logout | The modular runner substitutes its synthetic lifecycle for legacy logout. |
| intentional_endpoint_alias | GET | /dashboard/preferences.js | preferences_js | core_dashboard_preferences_js | Same static asset URL; endpoint name differs between compositions. |
| intentional_endpoint_alias | HEAD | /dashboard/preferences.js | preferences_js | core_dashboard_preferences_js | Same static asset URL; endpoint name differs between compositions. |
| intentional_endpoint_alias | OPTIONS | /dashboard/preferences.js | preferences_js | core_dashboard_preferences_js | Same static asset URL; endpoint name differs between compositions. |
| authorization_divergence | OPTIONS | /dashboard/quick-actions | update_dashboard_pins | core_dashboard_quick_actions | Same action path, but invalid CSRF is rejected as 403 by legacy and 400 by modular; valid admin actions and client denial are tested. |
| authorization_divergence | POST | /dashboard/quick-actions | update_dashboard_pins | core_dashboard_quick_actions | Same action path, but invalid CSRF is rejected as 403 by legacy and 400 by modular; valid admin actions and client denial are tested. |
| harness_dependency | GET | /login | — | login | Modular-only laboratory/helper route; it is not an equivalent legacy Dashboard route. |
| harness_dependency | HEAD | /login | — | login | Modular-only laboratory/helper route; it is not an equivalent legacy Dashboard route. |
| harness_dependency | OPTIONS | /login | — | login | Modular-only laboratory/helper route; it is not an equivalent legacy Dashboard route. |
| harness_dependency | GET | /preferences.js | — | preferences_js | Modular-only laboratory/helper route; it is not an equivalent legacy Dashboard route. |
| harness_dependency | HEAD | /preferences.js | — | preferences_js | Modular-only laboratory/helper route; it is not an equivalent legacy Dashboard route. |
| harness_dependency | OPTIONS | /preferences.js | — | preferences_js | Modular-only laboratory/helper route; it is not an equivalent legacy Dashboard route. |
