# G56 — armazenamento de preferências do Dashboard

## Resumo

G56 extraiu as operações SQL das preferências/pins para o contrato `DashboardPreferencesStore`, implementado por `SQLiteDashboardPreferencesStore` com uma factory de ligação injetável. A API Core existente, `DashboardPreferencesPort`, continua a receber identidade Core e ferramentas visíveis. O adapter deriva o âmbito no servidor e revalida identidade, membership e contexto de delegação antes de cada operação.

A composição aceita agora um store explícito e continua a escolher SQLite legacy por omissão, através de `clients.connect`. O esquema existente não mudou e não foram introduzidas migrations. Isto separa o ownership da persistência e permite outro backend por injeção; não torna ainda o armazenamento por omissão fisicamente independente de `clients.py`.

## Base e integração

- Base congelada G55: `29c5b5cd7a100f9d0bd5f4c3baf8270f6589808b` (`integration/g55-continuum`).
- Branch G56: `integration/g56-continuum`.
- Worktree: `C:\Users\Montas\Documents\47flare\worktrees\integration-bo-g56-inter`.
- HEAD da integração antes dos artefactos finais: `418e0a6839de4debbe86e9532376be04a2d9f2ce`.
- Commits especializados: Nexus `11ca01d2d4735915772cb94e354a8dc18be15d9c`; Aegis `673867ddb3a41173f3b8be5c7cb597dd27cd7de0`; Prism `c2360673189b47a2655ae72035bce55d581f79aa`.
- Commits locais seletivos na integração: `a0b8e1f`, `4ed17bd`, `07de8f8`, `418e0a6`.
- Não foram modificadas as worktrees especializadas nem a G55.

## Alterações

- `core/contracts.py`: `DashboardPreferenceScope`, `DashboardPreferenceState` e protocolo `DashboardPreferencesStore`.
- `core/legacy_modules/dashboard_preferences_store.py`: SQL de leitura/escrita encapsulado; não cria nem migra tabelas; valida scope e paths; writes usam `BEGIN IMMEDIATE` e a mesma transação cobre marcador explícito, defaults e pin/unpin.
- `core/legacy_modules/dashboard_preferences.py`: `LegacyDashboardPreferences` aceita store injetado, deriva o scope a partir da identidade e do contexto atuais e usa o store sem importar a façade de persistência.
- `core/dashboard_preferences.py`: mantém `enabled`, `read_pins` e `update_pin` como façade de compatibilidade; deixa de conter SQL.
- `core/dashboard.py` e `core/dashboard_lab.py`: composição aceita store explícito, recusa a combinação ambígua de store e port, e constrói o store legacy por omissão no limite de composição.
- Testes de concorrência, rollback, revogação, isolamento entre backends, wiring e compatibilidade G46.

## Dados e segurança

- A chave de persistência continua a ser `(principal, context_id, access_id)` e os pins `(principal, context_id, access_id, tool_path)`.
- Os defaults mantêm-se limitados às primeiras quatro ferramentas visíveis; a seleção vazia explícita permanece distinta da ausência de configuração.
- O store não recebe âmbito vindo do pedido HTTP. O adapter autentica a identidade contra o serviço Core e consulta novamente o contexto corrente. Contexto revogado é recusado com 403; não há escrita no store.
- A visibilidade continua filtrada pela shell e o endpoint mantém CSRF e autorização Core existentes.
- O store não executa DDL. Em schema ausente, leitura reporta indisponibilidade e escrita falha sem criar tabelas.
- Falha sintética durante inserção provoca rollback do marcador e dos pins/defaults.

## Testes

Ambiente: CPython 3.12.14 numa `.venv` própria da worktree G56, dependências instaladas offline pelos wheels G9.3; `pip check` passou. O runner G9.3 bloqueou rede e subprocessos, limitou SQLite ao diretório temporário e negou `ATTACH`.

Suite consolidada final por `dev/test.ps1`: **877 executados, 860 aprovados, 17 ignorados, zero falhas/erros**. Os 17 ignorados são 10 testes Linux Engine/Filer e 7 testes Email legacy desativados; continuam pendentes, não aprovados. `git diff --check` passou.

Cobertura G56: duas ligações SQLite concorrentes para pin duplicado; rollback após falha de storage; revogação entre pedidos; ausência de conta sem escrita; defaults e vazio explícito; pin/unpin; escopo de delegação; CSRF e distinção dos códigos HTTP; injeção de store no host e forwarding pelo factory laboratorial.

Na primeira suite integrada, um ensaio Aegis esperava leitura vazia depois de a conta ser revogada. O adapter correto falha fechado com 403. A expectativa foi corrigida e a suite completa repetida, sem falhas.

## Auditoria e estado

Seth concluiu a auditoria read-only da G55: integridade dos 15 itens do manifesto confirmada; GO condicionado para desenvolvimento sintético; independência física parcial; NO-GO para OAuth operacional, paridade total e publicação. G56 amplia a fronteira de persistência, mas a ligação SQLite legacy por omissão permanece declarada.

A auditoria read-only G56 será solicitada sobre o SHA final congelado. Até essa revisão, o parecer técnico é **GO para desenvolvimento e testes sintéticos**; não constitui autorização operacional, de instalação, publicação ou migração.

## Limitações

1. A implementação SQLite por omissão continua ligada ao connector de `clients.py`; não houve backend independente ativado nem migração dos dados existentes.
2. Os testes Linux Filer e os testes Email legacy permanecem ignorados.
3. Não foi testado com serviços, CTs, bases operacionais, credenciais ou dados de clientes.
4. A adaptação do factory comprova injeção de store; não demonstra paridade operacional nem substituição do Dashboard.

O manifesto e os hashes dos blobs integrados estão em `G56-integration-manifest.json`.
