# G54 Prism — Paridade da jornada de cliente

## Resultado e proveniência

- Base observada: G53 `9a190e54f9bcf9c1bdf503d0c96d49b3faa5f88c`.
- Branch: `feature/g54-client-parity`.
- Worktree: `C:\Users\Montas\Documents\47flare\worktrees\integration-bo-g54-prism`.
- Evidência: [G54-client-journey-parity.json](G54-client-journey-parity.json).
- Ambiente: Windows, Python 3.12.14, venv própria instalada a partir da wheelhouse offline G9.3.
- Testes dirigidos: 3 executados, 3 aprovados. Suite central completa: não executada nesta frente.

Os dois bootstraps foram exercitados com a fixture SQLite sintética `test_panel`. O Core-only usa o opt-in G53 e um fluxo OAuth falso limitado às identidades fixture. A fixture bloqueia sockets e subprocessos. Não houve contacto a Google, CTs, serviços externos, contas reais ou dados de clientes.

## Âmbito da contagem de rotas

O inventário inclui regras Flask cujo path começa por `/dashboard/client/`, é `/dashboard/client/`, começa por `/dashboard/select-account` ou começa por `/dashboard/tickets`. HEAD e OPTIONS foram retirados da lista de métodos. A contagem de 29/12 corresponde a objetos de regra (`Rule`) no `url_map`, e não a paths únicos nem a funcionalidades: uma regra com GET e POST conta uma vez; cada método/endpoint é contado separadamente na métrica adicional.

| Métrica no G53 | Portal legacy | Core-only | Interpretação |
|---|---:|---:|---|
| Regras Flask filtradas | 29 | 12 | Cada regra contada uma vez |
| Pares método/endpoint | 30 | 12 | Métodos explícitos; HEAD/OPTIONS excluídos |
| Padrões de path únicos | 27 | 10 | Vários métodos podem partilhar um path |
| Padrões só no Core-only | 0 | — | No âmbito do filtro |
| Padrões só no legacy | 17 | — | Rotas de módulos cliente ainda não montados no G53 Core-only |

Os 17 padrões legacy exclusivos estão discriminados no JSON: bases de dados, domínios, Email e operações de laboratório Email, ficheiros, histórico, alojamento, incidentes, PHP, recursos e servidores. Isto é uma diferença de composição/rotas disponíveis na fixture G53, não prova que cada funcionalidade esteja operacional nem que a diferença seja uma regressão do Core.

## Contratos de rota e autorização

| Percurso | Legacy | Core-only G53 | Evidência |
|---|---|---|---|
| `GET /dashboard/select-account` | `clients.select_account_page`, policy `account:select` | `core_auth.select_account_page`, sem policy do Plugin Manager; valida identidade cliente e contexts no handler | Ambos devolvem 200 após autenticação fixture; lista inclui o segundo contexto sintético |
| `POST /dashboard/select-account` | `clients.select_account`, policy `account:select`; chama `csrf_required()` e revalida através de `clients.py` | `core_auth.select_account`, sem policy do Plugin Manager; valida perfil cliente, CSRF e a port de account-selection | CSRF inválido: 403 em ambos. Seleção válida: 303 para `/dashboard/client/` em ambos |
| `GET /dashboard/client/` | `clients.client_dashboard`, policy `account:access`; handler revalida contexto via `clients.py` | `core_dashboard_client_home`, sem policy do Plugin Manager; valida identidade cliente e contexto selecionado antes de reutilizar a shell | 200 após seleção em ambos. O Core mostra a conta ativa; a página legacy não mostra o nome da conta nesta fixture |
| `GET /dashboard/tickets` | `support.ticket_list`, `support:view` | O mesmo endpoint e policy | 200 com permissão sintética de leitura em ambos |
| `GET /dashboard/tickets/new` | `support.ticket_new`, `support:manage` | O mesmo endpoint e policy | 403 para o contexto só de leitura em ambos |
| `POST /dashboard/tickets` | `support.ticket_create`, `support:manage` | O mesmo endpoint e policy | CSRF inválido é recusado; o estado HTTP diverge, conforme abaixo |

Ausência de policy metadata no blueprint Core de autenticação/landing não foi interpretada como ausência de autorização: esses handlers são composição host Core, fora do registo de rotas de plugins. Os guards e os resultados HTTP estão descritos separadamente.

## Jornadas HTTP

### Seleção, landing e catálogo

Com a mesma conta fixture e memberships equivalentes, ambos os percursos devolvem `200` na página de seleção, recusam CSRF inválido com `403`, aceitam a seleção com `303` e carregam a landing com `200`. Ambos apresentam navegação “Mudar de conta” e link para Tickets quando a permissão sintética de visualização existe.

Na fixture de G54, o portal legacy apresenta seis links de módulos cliente: `/dashboard/client/domains`, `/dashboard/client/history`, `/dashboard/client/hosting`, `/dashboard/client/php`, `/dashboard/client/resources` e `/dashboard/client/servers`. A composição Core-only G53 não apresenta links de módulos cliente porque apenas `legacy-support` está ativado e os restantes blueprints não estão montados. O Core apresenta o nome da conta ativa; o portal legacy não o apresenta na landing observada. Estas diferenças não foram escondidas nem normalizadas.

### Tickets e CSRF

A listagem Tickets responde `200` em ambos; a página de criação responde `403` porque a permissão é apenas de leitura. Um POST de criação com token CSRF inválido é recusado nos dois percursos, mas o portal legacy devolve `403` e o Core guard devolve `400`. A diferença de status fica registada como divergência de contrato/semântica HTTP pendente; esta tarefa não alterou runtime nem alinhou artificialmente as respostas.

### Revogação da delegação

Foi selecionado o contexto sintético delegado `CB` através da conta associada `CA`. Antes da revogação, a landing responde `200` nos dois bootstraps. Após desativar as delegações sintéticas de PHP e Tickets, ambos devolvem `302` para `/dashboard/select-account`, removem `context_client_id`, `access_client_id` e `client_id` da sessão e recusam a listagem Tickets com `403`. O texto da conta delegada aparece na shell Core e não na landing legacy, constituindo uma diferença de apresentação observada.

## Limites e pendências

- Esta é uma comparação do snapshot G53 indicado, não da integração G54 posterior.
- Não foi executada a suite central completa nesta worktree; só os três testes Prism dirigidos.
- Não foram testados OAuth real, Google, providers operacionais, serviços externos, outros módulos individualmente ou paridade de conteúdo/autorizações de todas as 17 rotas legacy exclusivas.
- A evidência cobre uma seleção direta e uma delegação sintética de um salto; não pretende provar todos os perfis ou combinações de permissões.
- O desacordo 403/400 para CSRF inválido em criação de Tickets requer decisão explícita sobre o contrato HTTP antes de qualquer alteração.
- Se a composição Core-only mudar na integração G54, a matriz e os testes devem ser repetidos contra o SHA integrado; não se deve tratar este snapshot como resultado da candidata G54.

## Ficheiros desta entrega

- `tests/test_g54_client_journey_parity.py` — três testes HTTP/estrutura sintéticos.
- `docs/core/G54-client-journey-parity.json` — inventário de regras, endpoints, métodos, policies e resultados observados.
- `docs/core/G54-PRISM.md` — interpretação, diferenças concretas e limites.
