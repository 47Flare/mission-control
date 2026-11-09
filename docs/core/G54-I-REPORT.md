# G54 — Extracção da leitura do Dashboard para uma porta Core

## Estado e base

- Branch: `integration/g54-continuum`.
- Worktree: `C:\Users\Montas\Documents\47flare\worktrees\integration-bo-g54-inter`.
- Base congelada G53: `9a190e54f9bcf9c1bdf503d0c96d49b3faa5f88c`.
- Finalidade: separar a leitura do Dashboard do shell Core, preservar a autoridade legacy existente e acrescentar evidência HTTP sintética de contexto e revogação.
- A G53 continua imutável. G54 não activa OAuth operacional, módulos operacionais, serviços, workers ou publicação.

## Inventário de dependências observado

| Fronteira | Dependência actual | Estado G54 |
|---|---|---|
| `auth.py` | Importa `clients`, Core OAuth/Authlib e `legacy_dashboard_composition`; monta o Dashboard no import do host. Declara login, callback, logout e handlers legacy. | Não alterado; continua a ser o bootstrap operacional/legacy. |
| `legacy_dashboard_composition.py` | Traduz módulos legacy em adapters Core, aplica o grafo declarativo de dependências e encaminha inicializadores; `legacy-core-foundation` chama `clients.initialise()`. | Não alterado. Continua a ponte de composição e a fonte de inicialização. |
| `clients.py` | Sessões legacy, clientes, memberships, grants, delegações, revogação, selecção de conta, rotas e acesso SQLite. | Continua a autoridade de identidade/contexto; nenhuma segunda store foi criada. |
| `core/legacy_adapters.py` | Identity, authorization, contexto, suporte e auditoria de compatibilidade; imports de `clients`/`support` são em grande parte preguiçosos. | Não alterado; continua adapter temporário. |
| `core/dashboard_shell.py` | Antes consultava directamente `clients`, `support` e `tool_catalog` para construir a landing. | Agora consome `DashboardReadModel` injectado; mantém a renderização, filtros por rota, composição do menu e autorização Core. |
| `core/legacy_modules/dashboard_read_model.py` | Não existia na base G53. | Adapter transitório por request que delega a `clients`, `support` e `tool_catalog`; sem SQL próprio, cache ou mutações. Verifica identity através da autoridade injectada pelo Plugin Manager e volta a resolver contexto e permissões em cada leitura. |
| `core/dashboard_preferences.py` | Ainda consulta `clients.py` para pins e preferências, incluindo operações de escrita autorizadas. | Não extraído nesta geração; dependência Core→legacy explicitamente pendente para G55. |
| Plugins Filer/Maily/SQL-Eler/Ticker/Activity | Pacotes Core existentes; cada um mantém as suas próprias portas e políticas. | Sem alterações a código interno, dependências ou configuração dos plugins. |

O grafo descreve imports e chamadas identificados em análise estática e por inspecção dos composition roots. Não prova ausência de efeitos laterais não alcançados pelos testes.

## Alteração funcional

O contrato Core acrescenta `DashboardReadModel.read(identity) -> DashboardReadData`. A factory host do Dashboard instala um adapter injectado ou selecciona o adapter transitório no limite de composição. O shell não importa handlers nem catálogo legacy. Se a porta não existir, a leitura falha fechada com HTTP 503; o adapter rejeita identidade divergente da authority Core e reavalia membership, delegações, permissões e rotas disponíveis por pedido.

A extração reduz dependências directas do shell, mas não torna os dados do Dashboard independentes: a implementação actualmente fornecida pelo host ainda delega em `clients.py`, `support.py` e `tool_catalog.py`. As preferências/pins continuam também ligadas a `clients.py`.

## Evidência de integração

Fontes especializadas confirmadas:

- Nexus, `feature/g54-dashboard-read-port`, commit `697bffd70c3748974275863009ffd28482a416f9`, com correcção adicional `638e6a2b7817ba1c790a4a87571131605550a592`. A correcção preserva o commit anterior, reproduz a divergência de subject entre Core lab e `LegacySessionIdentity`, e valida identidade através da authority do Plugin Manager.
- Aegis, `feature/g54-session-revocation-evidence`, commit inicial `321e29e8d46cb894cf205040b7430caaec5291c5` e reforço `a7aeb5ccca3eb3bf2cc16606b317e526d3a81322`. Os testes agora exigem 302 para `/dashboard/select-account` após perda do contexto, sessão autenticada preservada e HTTP 403 nos tickets revogados.
- Prism, `feature/g54-client-parity`, commit `b23c6fd5785df11027e94a19e7db27a2ee752173`, com teste HTTP, relatório e matriz JSON.

Adaptações do Inter: `core/dashboard.py` injecta a porta no host antes de instalar as rotas; `core/dashboard_shell.py` lê apenas o contrato e valida a correspondência do papel devolvido com a identidade Core.

## Testes já executados

Ambiente de dependências: CPython 3.12.14, `.venv` local G54 e 17 wheels da wheelhouse G9.3 instaladas offline; `pip check` sem dependências quebradas.

Validações dirigidas na worktree G54, com fixtures artificiais e temporários sob `.venv`:

- Jornadas G53 cliente (Core-only, HTTP, isolamento): 7/7.
- Contrato/read model Nexus: 4/4.
- Revogação Aegis: 2/2.
- Composição modular/legacy: 18/18.
- Harness HTTP de monitorização G48 e respetivo módulo: 13/13; a composição de teste instala explicitamente o read model host-owned antes da shell.
- Shell com plugin ausente/desactivado: 2/2.
- Fronteira read model G54: 4/4.
- Paridade Prism (rotas/policies, jornada de seleção+Tickets, revogação delegada): 3/3 na central.
- `py_compile`, `git diff --check` e `git diff --cached --check`: sem erros nas verificações repetidas após corrigir o nome de um caminho do comando.
- Suite completa G9.3, após a integração e adaptação do harness: 840 executados, 821 aprovados, 17 ignorados, 2 falhados na primeira repetição. As duas falhas eram os testes de monitorização G48 que montavam diretamente a shell sem injetar a nova porta host-owned. Após fornecer explicitamente `LegacyDashboardReadModel` nesse harness sintético, os 13 testes do módulo e imports passaram, e a suite completa terminou com 840 executados, 823 aprovados, 17 ignorados, zero falhas/erros.

Uma execução inicial da suite completa, antes da correcção Nexus `638e6a2`, encontrou 18 falhas associadas à comparação de identidade do adapter inicial e 17 ignorados. A reprodução levou à correcção na origem Nexus. Depois da integração Prism e do ajuste explícito do harness G48, a suite completa foi repetida e passou com 823 aprovados e 17 ignorados.

Uma execução avulsa de unittest fora do runner falhou na criação da SQLite temporária antes de iniciar os casos (`sqlite3.OperationalError: unable to open database file`) e a limpeza temporária devolveu `PermissionError`. Não é resultado funcional; os testes foram repetidos com `TEMP/TMP/TMPDIR` locais e controlados, e depois através dos comandos dirigidos indicados. Não se contam falhas desta invocação como testes executados.

## Auditoria independente anterior

Seth auditou read-only a G53 exacta: SHA `9a190e54f9bcf9c1bdf503d0c96d49b3faa5f88c`, worktree limpa e 13/13 artefactos do manifesto validados. Parecer: GO condicionado para desenvolvimento sintético; NO-GO para OAuth operacional, paridade total, substituição do Dashboard ou publicação. O finding P2 sobre respostas HTTP de revogação foi tratado por evidência G54 mais estrita, sem modificar a candidata G53.

## Pendências e limites

- A suite completa final passou após a adaptação do harness G48. A adaptação é apenas de composição de teste; a shell continua a devolver 503 quando a porta host-owned não está disponível.
- Divergência observada na matriz: POST `/dashboard/tickets` com CSRF inválido é rejeitado como 403 no legacy e 400 no Core. O efeito de segurança é a recusa em ambos; o status HTTP e o contrato correspondente permanecem diferentes. G54 não muda o guard.
- O adapter do read model ainda depende das autoridades legacy; não é independência física.
- `core/dashboard_preferences.py` mantém uma dependência directa de `clients.py` para pins.
- `auth.py`, OAuth operacional, inicializadores legacy e handlers continuam no grafo; G54 não prova paridade nem removibilidade.
- Os 17 ignorados continuam pendentes: 10 testes Linux Engine/Filer e 7 Email legacy. Não contam como aprovados.
- Sem Google, Stalwart, MariaDB, CTs, serviços reais, credenciais ou dados de clientes; sem migrations operacionais, push, deploy ou publicação.

## Próxima fatia recomendada

G55 deve extrair a leitura/escrita de pins através de um port host-owned, com escopo derivado da authority, CSRF do Core e revalidação de membership/delegação por operação. A próxima fase deve preservar o comportamento legacy e provar isolamento entre utilizadores, contas directas e delegadas antes de remover imports de `clients.py`.
