# G48 — Inventário de base das diferenças G47

- Base: `integration/g47-sinfonia` @ `4b6bfd8f23b9b9b1a668147c80f5a6f3d2a34cc9`
- Fonte: `docs/core/G47-P-REPORT.md`
- Diferenças HTTP caminho/método/endpoint: **52**.
- Diferenças de composição: **16** (métrica separada).
- Diferenças de configuração: **3** (métrica separada).
- Suite de referência na worktree G48: **701 executados, 684 aprovados, 17 ignorados, 0 falhas/erros**.
- Comparador de referência: **52 rotas/métodos, 0 divergências de policy, 16 composição, 3 configuração segura, `equal=false`**.

## Classificação individual das 52 linhas

| Classe G47 | Categoria G48 | Método | Caminho | Endpoint legacy | Endpoint modular | Grupo |
|---|---|---|---|---|---|---|
| harness_dependency | diferença intencional de laboratório | GET | `/__lab/callback` | — | core_lab_oauth_callback | modular_test_harness |
| harness_dependency | diferença intencional de laboratório | HEAD | `/__lab/callback` | — | core_lab_oauth_callback | modular_test_harness |
| harness_dependency | diferença intencional de laboratório | OPTIONS | `/__lab/callback` | — | core_lab_oauth_callback | modular_test_harness |
| harness_dependency | diferença intencional de laboratório | GET | `/__lab/login/<fixture_id>` | — | core_lab_oauth_start | modular_test_harness |
| harness_dependency | diferença intencional de laboratório | HEAD | `/__lab/login/<fixture_id>` | — | core_lab_oauth_start | modular_test_harness |
| harness_dependency | diferença intencional de laboratório | OPTIONS | `/__lab/login/<fixture_id>` | — | core_lab_oauth_start | modular_test_harness |
| harness_dependency | diferença intencional de laboratório | OPTIONS | `/auth/session/renew` | — | core_lab_session_renew | modular_test_harness |
| harness_dependency | diferença intencional de laboratório | POST | `/auth/session/renew` | — | core_lab_session_renew | modular_test_harness |
| harness_dependency | diferença intencional de laboratório | GET | `/client/login` | — | client_login | modular_test_harness |
| harness_dependency | diferença intencional de laboratório | HEAD | `/client/login` | — | client_login | modular_test_harness |
| harness_dependency | diferença intencional de laboratório | OPTIONS | `/client/login` | — | client_login | modular_test_harness |
| harness_dependency | diferença intencional de laboratório | GET | `/core/health` | — | core_health | modular_test_harness |
| harness_dependency | diferença intencional de laboratório | HEAD | `/core/health` | — | core_health | modular_test_harness |
| harness_dependency | diferença intencional de laboratório | OPTIONS | `/core/health` | — | core_health | modular_test_harness |
| intentional_endpoint_alias | diferença apenas de composição | GET | `/dashboard/` | dashboard | core_dashboard_home | endpoint_alias |
| intentional_endpoint_alias | diferença apenas de composição | HEAD | `/dashboard/` | dashboard | core_dashboard_home | endpoint_alias |
| intentional_endpoint_alias | diferença apenas de composição | OPTIONS | `/dashboard/` | dashboard | core_dashboard_home | endpoint_alias |
| auth_migration_gap | lacuna de autenticação com impacto operacional por verificar | GET | `/dashboard/client/login` | client_login | — | legacy_auth_routes |
| auth_migration_gap | lacuna de autenticação com impacto operacional por verificar | HEAD | `/dashboard/client/login` | client_login | — | legacy_auth_routes |
| auth_migration_gap | lacuna de autenticação com impacto operacional por verificar | OPTIONS | `/dashboard/client/login` | client_login | — | legacy_auth_routes |
| auth_migration_gap | lacuna de autenticação com impacto operacional por verificar | GET | `/dashboard/client/login/google` | client_google_login | — | legacy_auth_routes |
| auth_migration_gap | lacuna de autenticação com impacto operacional por verificar | HEAD | `/dashboard/client/login/google` | client_google_login | — | legacy_auth_routes |
| auth_migration_gap | lacuna de autenticação com impacto operacional por verificar | OPTIONS | `/dashboard/client/login/google` | client_google_login | — | legacy_auth_routes |
| missing_feature | rota funcional ausente na composição modular | GET | `/dashboard/domains` | domains | — | domains_read |
| missing_feature | rota funcional ausente na composição modular | HEAD | `/dashboard/domains` | domains | — | domains_read |
| missing_feature | rota funcional ausente na composição modular | OPTIONS | `/dashboard/domains` | domains | — | domains_read |
| missing_feature | rota funcional ausente na composição modular | OPTIONS | `/dashboard/domains/alerts` | domain_alerts | — | domains_alerts |
| missing_feature | rota funcional ausente na composição modular | POST | `/dashboard/domains/alerts` | domain_alerts | — | domains_alerts |
| missing_feature | rota funcional ausente na composição modular | OPTIONS | `/dashboard/domains/recipients` | domain_recipients | — | domains_recipients |
| missing_feature | rota funcional ausente na composição modular | POST | `/dashboard/domains/recipients` | domain_recipients | — | domains_recipients |
| missing_feature | rota funcional ausente na composição modular | GET | `/dashboard/incidents/<incident_id>` | incident | — | incident_read |
| missing_feature | rota funcional ausente na composição modular | HEAD | `/dashboard/incidents/<incident_id>` | incident | — | incident_read |
| missing_feature | rota funcional ausente na composição modular | OPTIONS | `/dashboard/incidents/<incident_id>` | incident | — | incident_read |
| auth_migration_gap | lacuna de autenticação com impacto operacional por verificar | GET | `/dashboard/login` | login | — | legacy_auth_routes |
| auth_migration_gap | lacuna de autenticação com impacto operacional por verificar | HEAD | `/dashboard/login` | login | — | legacy_auth_routes |
| auth_migration_gap | lacuna de autenticação com impacto operacional por verificar | OPTIONS | `/dashboard/login` | login | — | legacy_auth_routes |
| auth_migration_gap | lacuna de autenticação com impacto operacional por verificar | GET | `/dashboard/login/google` | google_login | — | legacy_auth_routes |
| auth_migration_gap | lacuna de autenticação com impacto operacional por verificar | HEAD | `/dashboard/login/google` | google_login | — | legacy_auth_routes |
| auth_migration_gap | lacuna de autenticação com impacto operacional por verificar | OPTIONS | `/dashboard/login/google` | google_login | — | legacy_auth_routes |
| lab_auth_substitution | diferença intencional de laboratório | OPTIONS | `/dashboard/logout` | logout | core_lab_logout | lab_logout_substitution |
| lab_auth_substitution | diferença intencional de laboratório | POST | `/dashboard/logout` | logout | core_lab_logout | lab_logout_substitution |
| intentional_endpoint_alias | diferença apenas de composição | GET | `/dashboard/preferences.js` | preferences_js | core_dashboard_preferences_js | endpoint_alias |
| intentional_endpoint_alias | diferença apenas de composição | HEAD | `/dashboard/preferences.js` | preferences_js | core_dashboard_preferences_js | endpoint_alias |
| intentional_endpoint_alias | diferença apenas de composição | OPTIONS | `/dashboard/preferences.js` | preferences_js | core_dashboard_preferences_js | endpoint_alias |
| authorization_divergence | diferença de autorização e resposta CSRF | OPTIONS | `/dashboard/quick-actions` | update_dashboard_pins | core_dashboard_quick_actions | quick_actions_csrf |
| authorization_divergence | diferença de autorização e resposta CSRF | POST | `/dashboard/quick-actions` | update_dashboard_pins | core_dashboard_quick_actions | quick_actions_csrf |
| harness_dependency | diferença intencional de laboratório | GET | `/login` | — | login | modular_test_harness |
| harness_dependency | diferença intencional de laboratório | HEAD | `/login` | — | login | modular_test_harness |
| harness_dependency | diferença intencional de laboratório | OPTIONS | `/login` | — | login | modular_test_harness |
| harness_dependency | diferença intencional de laboratório | GET | `/preferences.js` | — | preferences_js | modular_test_harness |
| harness_dependency | diferença intencional de laboratório | HEAD | `/preferences.js` | — | preferences_js | modular_test_harness |
| harness_dependency | diferença intencional de laboratório | OPTIONS | `/preferences.js` | — | preferences_js | modular_test_harness |

## Leitura funcional

- **10 linhas** são rotas de domínios/incidentes ausentes: seis de leitura e quatro de mutação. As rotas de leitura são o alvo funcional mais seguro, sob provider e fixtures sintéticos; as mutações exigem revisão adicional.
- **12 linhas** são as quatro rotas legacy de login (GET/HEAD/OPTIONS); OAuth real não foi migrado nem autorizado.
- **2 linhas** registam divergência de status para CSRF inválido em quick-actions; ambos recusam a operação.
- **6 linhas** são aliases de endpoint com URL igual.
- **22 linhas** pertencem ao harness/laboratório, incluindo logout sintético.

As contagens são linhas método/endpoint, não funcionalidades distintas. A redução funcional será reportada por grupo. Os 17 ignorados permanecem pendentes: 10 testes Linux Filer e 7 Email legacy. Os snapshots comparativos estão em `devdata/g48-baseline-parity` (ignorado pelo Git).
