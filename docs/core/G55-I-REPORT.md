# G55 — Extracção da fronteira de preferências do Dashboard

## Estado

- Base imutável G54: `a71ee1a60f530024e327a3c15df6adce53bd3033`.
- Integração G55: `integration/g55-continuum`, worktree `C:\Users\Montas\Documents\47flare\worktrees\integration-bo-g55-inter`.
- Estado: candidata G55 consolidada localmente; auditoria Seth G55 pendente.
- Seth concluiu a auditoria read-only G54: GO condicionado a desenvolvimento sintético; G54 continua separada e intocada.

## Problema delimitado

Em G54, `core/dashboard_preferences.py` consulta directamente `clients.py` para ler e alterar os pins. `core/dashboard_shell.py` chama esse módulo directamente na landing, na home de cliente e em `POST /dashboard/quick-actions`. Isto mantém a apresentação modular acoplada à autoridade de persistência legacy.

## Plano de G55

Definir um `DashboardPreferencesPort` Core, injectado pelo host, que recebe a identidade Core e a lista de ferramentas visíveis para cada operação. O adapter transitório continua a usar as tabelas existentes, mas deriva novamente o escopo do utilizador e do contexto activo no servidor, valida a identidade emitida pelo Core, verifica revogações e limita alterações às ferramentas autorizadas.

Ownership sem sobreposição:

- Nexus: contrato, adapter transitório e testes do port.
- Aegis: testes sintéticos de identidade, CSRF, revogação e isolamento.
- Prism: evidência de paridade legacy/modular para pins e preferências.
- Inter: composição host-owned, integração da shell, testes de wiring, validação consolidada e relatório/manifesto.

Entregas selectivas incorporadas:

- Nexus: `d9d231674d98b8c51375ab36cf4b2405dc326ff4` e correcção de estado sem conta `9e6186b36753a8ff9e201e43d99c78f55d9cc92c`.
- Aegis: `628ddf0962b2ab10dde1e2d8de0f83d8610a4e93`.
- Prism: `3f1e656315f0a2310fcfc5ce138abbe3c765bf25`.

## Invariantes

- Não introduzir uma segunda store nem alterar a autoridade de identidade.
- Não adicionar migrations; se as tabelas opcionais não existirem, a feature de pins permanece desactivada.
- O token CSRF continua obrigatório antes de qualquer mutação.
- Os caminhos recebidos do browser nunca determinam o escopo nem ampliam a lista de ferramentas visíveis.
- A identidade, membership, contexto delegado e grants são revalidados em cada pedido.
- Sem dados reais, serviços externos, CTs, push ou publicação.

## Integração realizada

O Core define `DashboardPreferencesPort` e `DashboardPreferencesSnapshot`; `create_modular_dashboard_app` instala o port antes da shell. O host escolhe `LegacyDashboardPreferences` por omissão ou aceita um adapter explícito. A shell não importa o repositório legacy. A landing e home cliente lêem o snapshot por pedido. `POST /dashboard/quick-actions` valida CSRF primeiro e fornece ao port apenas ferramentas que passam a política Core GET. Pins retornados são filtrados de novo contra a lista visível.

O adapter transitório continua a delegar a persistência em `core.dashboard_preferences`/`clients.py`. Não foi criada store paralela nem migration. Leitura sem contexto seleccionado devolve pins vazios para manter o percurso de login; escrita exige contexto activo.

## Evidência e pendências

A suite G54 na base foi 840 executados, 823 aprovados, 17 ignorados, zero falhas/erros. Os 17 ignorados (10 Linux Engine/Filer e 7 Email legacy) permanecem pendentes.

A primeira suite G55 foi 861 executados, 840 aprovados, 17 ignorados e quatro falhas nos fluxos de cliente delegado sem conta ainda seleccionada. A causa foi a porta Nexus recusar leitura antes da escolha de contexto, embora o fluxo legacy apresente a shell sem pins nessa fase. Nexus corrigiu a porta: `read` devolve pins vazios para uma identidade Core exacta e autenticada sem `account_id`, enquanto `update` continua a exigir contexto e é recusado antes de qualquer escrita. Identidades com conta declarada e contexto ausente continuam bloqueadas; com contexto activo, membership/delegação é revalidada.

Após a correcção, os testes dirigidos Nexus e regressões G44/G46/G47/modular passaram (39/39). As provas G55 da shell/host, Aegis e Prism passaram (18/18). A suite central final `dev/test.ps1` passou: **861 executados, 844 aprovados, 17 ignorados, zero falhas/erros**. Os 17 ignorados continuam identificados e não contam como aprovados: 10 Linux Engine/Filer e 7 Email legacy.

Ambiente: CPython 3.12.14 numa `.venv` independente da worktree G55; as dependências foram instaladas offline dos wheels G9.3 e `pip check` passou. O runner bloqueou rede, processos externos, SQLite fora da raiz temporária e `ATTACH`.

O Seth concluiu a auditoria read-only G54 com GO condicionado a desenvolvimento sintético. Encontrou uma divergência P2 entre o hash do manifesto G54 e o `ACTIVE_MISSIONS.md` congelado, além das dependências legacy e divergência de status CSRF já descritas. G54 não foi alterada; o manifesto G55 é calculado de novo sobre os blobs G55 efectivos.
