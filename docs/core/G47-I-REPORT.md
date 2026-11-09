# G47-I — Relatório de integração

## Resumo

A G47 foi integrada selectivamente na branch `integration/g47-sinfonia`, criada sobre a G46 congelada (`b4c6623bed18eb088c853282b6bdc628d2f58705`). As cinco frentes especializadas entregaram commits locais, revistos por caminho e integrados por cherry-pick. A suite G9.3 final passou com **701 testes executados, 684 aprovados, 17 ignorados e zero falhas/erros**.

A candidata avançou em composição OAuth injetável, state OAuth laboratorial de consumo único, extração dos adapters de Resources/Domains, validação HTTP do Dashboard e classificação reproduzível da paridade. A comparação mantém **52 diferenças caminho/método/endpoint**; não houve redução numérica. A matriz tornou essas diferenças verificáveis e distinguiu lacunas reais de aliases, substituições do laboratório e dependências do harness.

## Candidata e proveniência

- **Branch:** `integration/g47-sinfonia`
- **Worktree:** `C:\Users\Montas\Documents\47flare\worktrees\integration-bo-g47-inter`
- **Base G46:** `b4c6623bed18eb088c853282b6bdc628d2f58705`
- **Último commit de integração de código/entregas:** `79a49ce43700b476e90a0e381c7754a66d3627c6`
- **Commit documental/final:** este relatório e o manifesto são incluídos no commit final da entrega; o SHA completo é indicado no handoff e no HEAD da branch.
- **Manifesto:** `docs/core/G47-integration-manifest.json`

### Delegações efectivas

| Agente | Branch/worktree | Commit de origem | Commit integrado | Resultado |
|---|---|---|---|---|
| Forge | `feature/g47-core-identity` / `integration-bo-g47-forge` | `cefb346daf518a7ab8365f2f64e699696df9fdaf` | `cbbbd77c25cf502344521adaa026fb668293e48c` | Extrai composição OAuth para factory Core injetável; fluxo/Authlib legacy preservado. |
| Aegis | `feature/g47-oauth-state` / `integration-bo-g47-aegis` | `371c0e1b21bae1b7d583327014f879404ab83d34` | `c4d9165b9d14b64028091a1c3ad9f01742fae2a7` | Contrato e testes concorrentes; consumo atómico limitado ao SQLite laboratorial. |
| Vega | `feature/g47-dashboard-functional` / `integration-bo-g47-vega` | `df943d2e63103475e7403bb0d92b97a11c7cb2ed` | `85622edcbe49bd81d392454dfbbe5e44bfd8809b` | Rótulo do papel PT/EN corrigido; destinos HTTP, conteúdo e contextos testados. |
| Nexus | `feature/g47-module-extraction` / `integration-bo-g47-nexus` | `ec28886b4267cc394e9cc737b7b24422666b9ac4` | `16de28f61bb075bd25fac9b6c1d8799653dc299b` | Adapters de Resources/Domains extraídos para `core/legacy_modules/catalogs.py`. |
| Prism | `feature/g47-parity` / `integration-bo-g47-prism` | `a84f61bddc7d0c92800e0cb6480d6e43183e04d5`; relatório `42af79bf819237745946d386b66fb2fcb262265a` | `4ee1c55c460649377d1d82a24166286dc8c0bfbe`; relatório `79a49ce43700b476e90a0e381c7754a66d3627c6` | Matriz de 52 deltas, comparação reprodutível e evidência HTTP sintética. |

O Inter criou seis worktrees limpas na base comum. Os cinco especialistas trabalharam em branches próprias; os deltas foram incorporados apenas depois de confirmar commit, caminhos, `git diff --check` e limpeza das origens. Seth concluiu a auditoria read-only G46-A na branch G46 congelada; a G46 recebeu GO condicionado para continuidade laboratorial, NO-GO para paridade total e nenhuma aprovação operacional. A G47 não foi auditada independentemente.

## Alterações verificáveis

### Core e identidade — Forge

`auth.py` delega a composição do fluxo OAuth legacy para `build_legacy_oauth_flow`, em `core/legacy_identity.py`, através de dependências explícitas. A factory valida serviços, provider e state store; não cria fallback. O bootstrap e as rotas Authlib permanecem no caminho legacy. Não foi criada outra autoridade de identidade nem foi contactado Google.

### Segurança OAuth — Aegis

`core/oauth_lab.py` mantém a API `store(state, nonce)` / `consume(state) -> nonce | None` e foi endurecido nos limites de expiração/clock. Testes concorrentes verificam que callbacks com conexões distintas têm um único consumidor vencedor, com replay e falhas fechadas. A garantia observada é SQLite local transacional em ambiente sintético; não demonstra store distribuída nem OAuth operacional.

**Bloqueio não resolvido:** o callback Google legacy continua a usar o mecanismo de sessão existente e conserva a limitação de consumo não atómico entre callbacks concorrentes. A factory Core não altera esse caminho. O state atómico da G47 só é usado quando a store laboratorial é injectada explicitamente.

### Extração modular — Nexus

Os catálogos/adapters de Resources e Domains passaram para `core/legacy_modules/catalogs.py`; `legacy_dashboard_composition.py` usa a nova fronteira. Foram preservados endpoints, métodos, policies, CSRF e dependência Hosting. Os handlers, templates e dados continuam legacy. A ausência testada simula falha de importação; não prova wheel independente ou remoção física dos handlers.

### Dashboard — Vega

O rótulo Superadmin/cliente da shell modular respeita PT/EN. Testes HTTP sintéticos verificam destinos do catálogo, conteúdo de Clientes e Tickets, contexto de cliente/delegado e ausência de links administrativos não montados.

Monitorização/Domínios e detalhe de Incidentes continuam fora do Dashboard modular: os handlers legacy dependem de SSH/monitorização e algumas rotas alteram configuração. Não foi criada página fictícia nem se executou esse código.

### Paridade — Prism

`core/composition_parity.py` e `dev/compare_compositions.py` geram uma matriz por caminho/método/endpoints com classes explícitas e fallback `not_verified`. A evidência HTTP cobre conteúdo e autorização representativos; zero diferenças de policy do Plugin Manager não é tratado como prova de equivalência de todos os handlers legacy.

## Comparação final de composição

Reproduzida na integração com `dev/compare-compositions.ps1` e `dev/compare_compositions.py`:

| Medida | Resultado |
|---|---:|
| Diferenças caminho/método/endpoint | 52 |
| Diferenças de policies expostas pelo Plugin Manager | 0 |
| Diferenças de módulos/dependências | 16 |
| Diferenças de configuração host segura | 3 |
| Perfis de navegação comparados | 2 |
| Igualdade total | `false` |

As 52 diferenças classificadas são: 6 aliases de endpoint, 2 diferenças estruturais no quick-actions com divergência de status CSRF (403 legacy / 400 modular), 2 substituições sintéticas de logout, 12 lacunas de migração de autenticação, 10 rotas administrativas Domínios/Alertas/Incidentes ausentes e 20 dependências do harness modular. O total estrutural não diminuiu na G47; não se declara paridade. A resposta CSRF inválida é recusada nos dois caminhos testados.

## Testes

Na integração final, com o runner `dev/test.ps1`, Python 3.12.14 e dependências instaladas offline na `.venv` da própria worktree:

- **701 executados**
- **684 aprovados**
- **0 falhas/erros**
- **17 ignorados**
- `git diff --check`: sem erros nos deltas integrados
- Comparador final: 52 deltas, `equal=false`

Os 17 ignorados continuam identificados: 10 testes Filer dependentes de Linux e 7 testes Email legacy. Não contam como aprovados. Testes dirigidos G47 executados na integração: Aegis/Forge full suite conjunta antes dos restantes deltas (689, 672 aprovados, 17 ignorados); Vega+Nexus (6/6); Prism (6/6). A suite final de 701 é a validação consolidada posterior a todos os commits.

## Funcionalidades e limites operacionais

- Filer, Maily, SQL-Eler e Ticker mantêm o estado e as travas da G46; não foram ativados workers, providers ou transportes.
- Não foram contactados Google, Stalwart, MariaDB, CTs ou serviços externos.
- Não foram usados dados de clientes, credenciais reais, migrations operacionais ou SQLite operacional.
- Não houve push, deploy ou publicação.
- As sessões, a identidade e a autoridade de permissões continuam vinculadas ao bootstrap/autoridades existentes; a G47 não demonstra OAuth operacional novo nem revogação operacional durável.
- Os testes Linux Filer e Email legacy permanecem pendentes.

## Parecer

**Integração estrutural:** GO condicionado — cinco entregas seletivas revistas e suite consolidada aprovada.

**Segurança laboratorial:** GO condicionado — testes sintéticos passaram; state concorrente seguro só está demonstrado para a store SQLite laboratorial.

**Preservação funcional:** GO condicionado — rotas e conteúdo representativos testados; as áreas de Domínios/Incidentes ainda não foram migradas.

**Paridade do Dashboard:** NO-GO para paridade total — 52 diferenças caminho/método/endpoint permanecem e a igualdade do comparador é falsa.

**Modularidade:** progresso parcial — composição OAuth foi extraída e dois adapters foram agrupados, mas handlers e dependências centrais continuam legacy; o Dashboard não está independente.

**Publicação operacional:** não autorizada nem avaliada.

## Pendências para G48

1. Desenhar e rever a migração do callback OAuth legacy para consumo server-side atómico sem mudar a autoridade de identidade; requer testes específicos do fluxo e de concorrência antes de qualquer ativação.
2. Definir uma interface segura de leitura de Domínios/Incidentes sem SSH implícito; separar alertas mutáveis e não os ativar.
3. Decidir/documentar a divergência 403/400 de CSRF e a configuração de renovação de sessão antes de comparar comportamento operacional.
4. Executar os 10 testes Filer Linux e 7 testes Email legacy num ambiente autorizado apropriado.
5. Continuar extração dos handlers, schemas e inicializadores sem declarar instalação independente nem equivalência operacional.

**Sem push ou publicação.**
