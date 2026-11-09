# G56 Prism — Paridade de pins após a fronteira Core

## Proveniência

- Base verificada: `29c5b5cd7a100f9d0bd5f4c3baf8270f6589808b` (`G55: route Dashboard preferences through Core port`).
- Branch: `feature/g56-preferences-parity`.
- Worktree exclusiva: `C:\Users\Montas\Documents\47flare\worktrees\integration-bo-g56-prism`.
- Artefactos: `tests/test_g56_preferences_parity.py` e `G56-client-preferences-parity.json`.
- Todos os dados são sintéticos. Não foram usados serviços externos, CTs ou bases operacionais.

## Método e separação do armazenamento

O percurso legacy utiliza as tabelas SQLite sintéticas `dashboard_pin_preferences` e `dashboard_pins`. No teste Core, o host injeta um `DashboardPreferencesPort` falso, em memória, na extensão da aplicação antes de fazer pedidos. Os testes medem que mutações Core não alteram as tabelas SQLite legacy. Isto exercita a fronteira HTTP/port e a separação de efeitos do host.

Limite importante: o adapter host por omissão nesta base continua a ser `LegacyDashboardPreferences`, que delega no repositório SQLite legacy. O port em memória é uma fixture de integração independente, não uma implementação operacional. Portanto, a evidência comprova que o Core shell usa o port injectado, mas não que o armazenamento predefinido já tenha sido migrado para backend independente.

## Rotas, métodos e políticas

| Operação | Legacy | Core |
|---|---|---|
| Landing | `GET /dashboard/client/` → `clients.client_dashboard`, policy `account:access` | `GET /dashboard/client/` → `core_dashboard_client_home`, handler host, sem metadata de policy do Plugin Manager |
| Pins | `POST /dashboard/quick-actions` → `update_dashboard_pins`, sem metadata de policy do Plugin Manager | `POST /dashboard/quick-actions` → `core_dashboard_quick_actions`, sem metadata de policy do Plugin Manager |

As rotas e métodos comparados coincidem. A autorização é observada no comportamento dos handlers e no catálogo filtrado; `null` na tabela de policies não é por si só uma conclusão de rota sem autorização. CSRF inválido resulta em `403` no legacy e `400` no Core. Ambos recusam a mutação; os códigos não foram normalizados.

## Evidência HTTP e de estado

- Defaults no snapshot: legacy apresentou `/dashboard/client/domains`, `hosting`, `php` e `resources`; Core apresentou apenas `/dashboard/tickets`. As listas visíveis são diferentes, por isso a contagem de pins não é usada como critério de igualdade.
- Em ambos os percursos, POST autorizado de pin/unpin respondeu `303`. Remover os pins visíveis criou estado explicitamente vazio, persistido e apresentado como “Sem ações afixadas.”.
- A preferência vazia de CA não contaminou o contexto delegado CB com acesso através de CA. A mutação Core de CB ficou apenas no armazenamento em memória; a mutação legacy criou o respetivo escopo SQLite.
- Ao revogar a permissão sintética `support:view`, ambos esconderam o link Tickets. A preferência guardada permaneceu em cada backend; filtrar um caminho que deixou de estar visível não apagou os dados.
- Ao revogar a delegação sintética CB através de CA, ambos redirecionaram o utilizador para `/dashboard/select-account` e removeram o contexto selecionado da sessão. Os registos de preferência/pin permaneceram no SQLite legacy e no port Core em memória, respetivamente.
- O teste CSRF confirma que a rota Core não chama `port.update` quando o token é inválido.

## Testes e limites

Execução focada: **5/5 aprovados**, 0 falhados, 0 ignorados. O teste usa `test_panel` com SQLite sintética e um port Core em memória. Não foi executada a suite completa.

O ensaio não prova paridade do catálogo completo, acessos operacionais, revogação de todas as classes de grants, implementação de storage de produção ou comportamento de outro host. O acesso/contexto foi limitado a CA direto e CB delegado via CA. O resultado deve ser repetido quando um host independente concreto implementar e injectar o port.
