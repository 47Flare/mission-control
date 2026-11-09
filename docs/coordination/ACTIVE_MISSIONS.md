# Estado atual — Operação Libertação Total

## Overlay atual — G57 ligação de preferências (implementação integrada; fecho documental)

- Base congelada G56: `642c2649ff36954d08b04645a34697b77b66c29c`; branch G57 `integration/g57-continuum`, worktree `integration-bo-g57-inter`.
- Inter HEAD antes do fecho documental: `74900f22f3ec9769a374932350c12639a1cfaa2c`. A ligação SQLite foi adaptada após a suite inicial porque o runner G9.3 rejeita a URI genérica `file:...mode=rw`; a suite completa no estado adaptado passou com 887 executados, 870 aprovados, 17 ignorados e zero falhas/erros.
- Nexus `fd98164e327f0a87ba090451b59e05c7106feb29`, Aegis `c4ad9f65d538d5c4ab5696164c2dac3489461505` e Prism `3ae4e490cd34382f9e597d1cb6413706cdfdab24` foram integrados seletivamente. As três worktrees especializadas estão limpas.
- O caminho default deixou de chamar diretamente `clients.connect`; continua a usar o mesmo `CLIENTS_DB`, schema e dados legacy. A validação `is_file()` seguida de `sqlite3.connect()` tem uma janela de corrida teórica e não é declarada equivalente a `mode=rw`.
- A G57 não está auditada por Seth até congelar o SHA final. Parecer anterior G56 continua condicionado a desenvolvimento sintético; não constitui aprovação G57.
- A suite conserva 17 testes ignorados: 10 Linux Engine/Filer e 7 Email legacy. Sem CTs, serviços reais, OAuth/Google, dados reais, migrations operacionais, push ou publicação.
- Próximo incremento funcional: jornada cliente completa através do bootstrap modular normal, iniciada numa branch/worktree nova a partir do SHA G57 congelado.

## Histórico — G55 DashboardPreferencesPort (concluída)

- Base congelada G54: `a71ee1a60f530024e327a3c15df6adce53bd3033`; branch `integration/g55-continuum`, worktree `integration-bo-g55-inter`. G54 permanece preservada após auditoria Seth read-only: GO condicionado a validação sintética; um P2 de hash stale no manifesto `ACTIVE_MISSIONS.md`, sem alteração da candidata congelada.
- Inter é dono da composição e shell (`core/dashboard.py`, `core/dashboard_shell.py`), integração, regressões e documentação central.
- Nexus (`feature/g55-dashboard-preferences`, `integration-bo-g55-nexus`) é dono do contrato/adapter de preferências e respetivos testes.
- Aegis (`feature/g55-preferences-security`, `integration-bo-g55-aegis`) é dono de provas sintéticas de identidade, escopo, CSRF e revogação.
- Prism (`feature/g55-preferences-parity`, `integration-bo-g55-prism`) é dono da evidência de paridade de pins e preferências. Todas as quatro worktrees partiram do SHA G54 exato.
- Entregas commitadas e revistas: Nexus `d9d231674d98b8c51375ab36cf4b2405dc326ff4` + correcção `9e6186b36753a8ff9e201e43d99c78f55d9cc92c`; Aegis `628ddf0962b2ab10dde1e2d8de0f83d8610a4e93`; Prism `3f1e656315f0a2310fcfc5ce138abbe3c765bf25`.
- Suite final G9.3: 861 executados, 844 aprovados, 17 ignorados, zero falhas/erros. Mantêm-se pendentes 10 testes Linux Engine/Filer e 7 Email legacy. A primeira execução encontrou quatro recusas de cliente sem contexto; a porta foi corrigida para permitir apenas leitura vazia sem conta e manter mutações bloqueadas.
- Âmbito: remover a dependência direta da shell de `clients.py` através de um port host-owned para pins; manter persistência transitória sobre as tabelas existentes, sem migrations nem alterações aos handlers legacy.
- Não alterar G54 ou os ramos dos especialistas. Sem serviços reais, CTs, credenciais/dados reais, migrations operacionais, push ou publicação.
- Próximo: solicitar a Seth auditoria read-only da candidata G55 congelada e iniciar G56 noutra branch/worktree a partir do mesmo SHA enquanto a auditoria decorre.

## Overlay atual — G54 porta de leitura do Dashboard (concluída; auditoria pendente)

- Base exacta: G53 congelada `9a190e54f9bcf9c1bdf503d0c96d49b3faa5f88c`; branch `integration/g54-continuum`, worktree `integration-bo-g54-inter`; integração funcional `0f184dfb848a8da2c9851eadd9ce6517aa6156b9`.
- Ownership: Inter — `core/dashboard.py`, `core/dashboard_shell.py`, manifesto/relatório/coordenação; Nexus — contrato e adapter em `core/contracts.py`, `core/legacy_modules/dashboard_read_model.py`; Aegis — prova de contexto/sessão/revogação; Prism — matriz HTTP e paridade de jornada.
- Nexus: `feature/g54-dashboard-read-port`, commits `697bffd70c3748974275863009ffd28482a416f9` e `638e6a2b7817ba1c790a4a87571131605550a592`; worktree limpa.
- Aegis: `feature/g54-session-revocation-evidence`, commits `321e29e8d46cb894cf205040b7430caaec5291c5` e `a7aeb5ccca3eb3bf2cc16606b317e526d3a81322`; worktree limpa.
- Prism: `feature/g54-client-parity`, entrega em validação; sem runtime sob ownership Prism.
- Resultado: suite G9.3 com 840 testes executados, 823 aprovados, 17 ignorados e zero falhas/erros. Os 17 ignorados continuam pendentes: 10 Linux Engine/Filer e 7 Email legacy. A primeira repetição encontrou duas falhas nos testes HTTP G48 porque não injectavam a nova porta; o harness sintético passou a injectá-la explicitamente, sem alterar a recusa fail-closed da shell.
- A G54 move a leitura do catálogo/contexto para uma porta host-owned e mantém o adapter sobre `clients.py`/`support.py`/`tool_catalog.py`. A independência física permanece pendente. `dashboard_preferences.py` continua dependente de `clients.py`.
- G53 permanece intocada. Sem serviços reais, Google, CTs, dados/credenciais, migrations operacionais, push ou publicação. Os 17 testes historicamente ignorados mantêm-se pendentes.
- Próximo: auditoria Seth read-only do SHA congelado G54; em paralelo, iniciar G55 numa worktree independente a partir da candidata congelada, sem alterar G54.

## Overlay atual — G53 jornada de cliente Core-only

- Base: candidata G52 `ae6043d7d64a4b2db6088fd42251f64acf50bf3c`, preservada.
- Central G53: `integration/g53-client-journey` @ `9a190e54f9bcf9c1bdf503d0c96d49b3faa5f88c`, worktree `integration-bo-g53-inter`, limpa e preservada.
- Integradas selectivamente as entregas Nexus `e2bd28af4ea218614633441aa9108ba7806518e5`, Prism `2810129770e07e1d0d5aaa6a7b94d24a2df4b1d7` e Aegis `4b849635c4fd61736d7302f1cf3fb4c23c517d79`. A landing `/dashboard/client/` mantém opt-in explícito `FLAREBO_LAB=1`; o default legacy e o OAuth operacional não mudaram.
- Suite G53: 827 executados, 810 aprovados, 17 ignorados, zero falhas/erros. Os 17 continuam pendentes: 10 Linux Engine/Filer e 7 Email legacy.
- Seth auditou read-only exatamente o SHA G53: 13/13 artefactos de manifesto válidos; GO condicionado para desenvolvimento sintético, NO-GO para OAuth operacional, paridade total, substituição ou publicação.
- O parecer Seth assinalou que os testes de revogação G53 aceitam vários códigos HTTP; G54 acrescenta provas que fixam a re-seleção de conta e a resposta 403 dos tickets, sem reescrever G53.
- G54 decorre numa worktree e branch novas a partir do SHA G53; sem Google, serviços, CTs, credenciais/dados reais, migrations operacionais, push ou publicação.

## Overlay actual — G52 candidata consolidada; auditoria concluída

- Candidata central: `integration/g52-continuum`; base G51 congelada e preservada em `817402c89d7f33c8f9c6f05ba83d272259642e6`.
- Entregas finais integradas selectivamente: Aegis `a6f8abc376b03c89f75e6dd8ef8942d29d992fe0`, Prism `ac56b615988f0647c7bd3b05ee6186bb80769f41`, Nexus `8d761586d4d2cf06e0f8f172dfc5f3ac8d9edab9`. O commit Nexus intermédio com rotas manuais foi revisto e não integrado.
- Suite G52 central: 820 executados, 803 aprovados, 17 ignorados, zero falhas/erros. Os 17 ignorados permanecem pendentes: 10 Linux Filer e 7 Email legacy.
- Seth confirmou o SHA exato, worktree limpa e 11/11 artefactos do manifesto sem divergências Git blob/SHA-256. Parecer condicionado: GO para desenvolvimento sintético; NO-GO OAuth operacional, paridade total/substituição do Dashboard e publicação. O Seth não repetiu a suite.
- `git diff --check` G51→G52 passou. G52 permanece preservada; G53 decorre noutra worktree.
- Sem OAuth/Google operacional, serviços/CTs, credenciais/dados reais, migrations operacionais, workers, push, publicação ou deploy.

## Overlay atual — G51 consolidada; auditoria pendente

- Candidata: branch `integration/g51-continuum`, a congelar após o commit final documental; base funcional G50 `4ef013bd65a9d59baf96711f03ad020fab8db18a`, preservada.
- Entregas integradas selectivamente: Prism `aa2719237d24be815019f252a28769ba97b6d6ba`, Aegis `c0954c9154932c664a8e920c35adcf9eba7e0261`, Nexus `dcdcda816f3f566af9d036a393d00ab39d7be75a`. Worktrees especializadas limpas; Inter único escritor central.
- Commits centrais: `770276b5f6f37745ee1dba783922e2ed81790372`, `361c7ae650302b1121b355e62db58af8516acba0`, `8cfc76bd5077ec695dd0ff6acc9a59f3817c0274`.
- Suite central: 814 executados, 797 aprovados, 17 ignorados, zero falhas/erros. Ignorados continuam pendentes: 10 Linux Filer e 7 Email legacy.
- Evidência permanece sintética: sem Google/serviços/CTs, credenciais ou dados reais, migrations operacionais, workers, push, publicação ou deploy. OAuth operacional, paridade integral e substituição continuam NO-GO.
- Próximo: congelar SHA e manifesto G51, solicitar auditoria Seth read-only; iniciar G52 em branch/worktree nova a partir do SHA congelado, sem aguardar a auditoria para trabalho independente.

## Overlay atual — G50 Composição segura de autenticação

- Candidata congelada a partir da G49 `02a30ebe63f267c4b0e40c5dbcfd2000d489cafe`; branch `integration/g50-continuum`, worktree `integration-bo-g50-inter`. G48/G49 permanecem imutáveis.
- Integração selectiva de Forge `ddf5aaf`, Aegis `3206ec3`, Nexus `b879080`, Vega `1f29596` e Prism `b3e159b`; origem e worktrees limpas verificadas. O manifesto final regista SHAs completos, blobs e hashes.
- Suite central G9.3: 802 executados, 785 aprovados, 17 ignorados, 0 falhas/erros. Os 10 Linux Filer e 7 Email legacy continuam pendentes.
- Seth auditou a base G49: após leitura correcta da propriedade `artifacts`, os 29 blobs/hashes foram confirmados. GO condicionado apenas para desenvolvimento sintético; NO-GO operacional/paridade/publicação. Auditoria da candidata G50 pendente.
- Estado funcional: sessão preservada em falhas OAuth Core sintéticas; state store ligada apenas ao bootstrap sintético opt-in; port de conta delega em `clients.py` mas ainda não é injectada automaticamente; redirect login é condicionado à rota; Prism usa fixtures e não prova transições HTTP reais.
- Sem OAuth operacional, Google, CTs, serviços reais, migrations operacionais, push, publicação ou deploy.

## Overlay da Operação Libertação Total — G49 (em curso)

- Base congelada e preservada para Seth: `integration/g48-convergencia` @ `3ef09db72bc3d8255c83a051ff1b9d51a9bed243`.
- Integração G49: `integration/g49-continuum`, `C:\Users\Montas\Documents\47flare\worktrees\integration-bo-g49-inter`; único escritor de integração: Inter.
- Worktrees especializadas criadas no mesmo SHA G48: Forge `feature/g49-core-identity` (`integration-bo-g49-forge`); Vega `feature/g49-dashboard-functions` (`integration-bo-g49-vega`); Aegis `feature/g49-oauth-state` (`integration-bo-g49-aegis`); Nexus `feature/g49-module-extraction` (`integration-bo-g49-nexus`); Prism `feature/g49-http-parity` (`integration-bo-g49-prism`). Todas as cinco entregas estão commitadas e as worktrees foram verificadas limpas.
- Threads nativas Codex: Seth concluiu auditoria read-only G48. Forge, Vega, Aegis, Nexus e Prism concluíram entregas especializadas; o Inter reviu e integrou seletivamente os deltas, sem modificar as worktrees de origem.
- Estado G49: integração `integration/g49-continuum` derivada de `3ef09db`; checkpoint documental `38fe3d5` e checkpoint de evidência `b9718d3`; entregas seletivas e adaptação das rotas Core integradas. Suite final 788/771/17/0; aguarda fixação do SHA documental e auditoria Seth.
- Parecer Seth G48: GO condicionado para trabalho sintético; NO-GO para paridade/substituição integral e OAuth operacional. Manifesto 30/30 blobs/hashes confirmado; 17 testes continuam ignorados.
- Entregas G49 integradas: Nexus extraiu o catálogo declarativo mantendo a fachada; Prism endureceu a comparação de evidência sem alterar fixtures G48; Aegis entregou store OAuth SQLite server-side e wrapper bound à sessão, sem ligação ao bootstrap; Forge criou factory de rotas Core; Vega entregou template modular PT/EN. A factory só é montada quando o host injeta `oauth_flow`; rotas cliente exigem porta explícita de seleção e não coexistem com a composição do portal legacy.
- Evidência base: G48 declarou 750 testes (733 aprovados, 17 ignorados, zero falhas), 16 lacunas HTTP funcionais, duas revisões quick-actions/CSRF e três métodos callback não verificados. A store OAuth atómica continua apenas laboratorial; callback `auth.py` continua a usar `SessionOAuthStateStore`.
- Limites G49: sem push/publicação/deploy, CT/Proxmox/rede, serviços reais, Google/Stalwart/MariaDB, credenciais/dados reais ou migrations operacionais. G48 permanece read-only. A store atómica Aegis continua não ligada ao callback publicado; rotas/mutações de domínio continuam fora do âmbito desta integração; 17 testes permanecem ignorados.

### Estado anterior — G47 Operação Sinfonia

Base congelada: `integration/g46-continuum` em `b4c6623bed18eb088c853282b6bdc628d2f58705`.
Integração: `integration/g47-sinfonia` em `C:\Users\Montas\Documents\47flare\worktrees\integration-bo-g47-inter`.
As cinco worktrees especializadas foram criadas no mesmo SHA. O Inter é o único escritor de coordenação nesta missão.

| Frente | Responsável | Branch/worktree | Estado | Fronteira e dependências |
|---|---|---|---|---|
| G47 Inter — composição e integração | Inter | `integration/g47-sinfonia` / `integration-bo-g47-inter` | Concluída, candidata local pronta para auditoria | Cinco entregas revistas e integradas; suite consolidada aprovada; relatório e manifesto G47 versionados; sem push/publicação. |
| G47 Core/identidade | Forge | `feature/g47-core-identity` / `integration-bo-g47-forge` | Concluída e integrada | Origem `cefb346`; integração `cbbbd77`; factory OAuth Core injetável, sem mudança operacional de Authlib. |
| G47 Dashboard | Vega | `feature/g47-dashboard-functional` / `integration-bo-g47-vega` | Concluída e integrada | Origem `df943d2`; integração `85622ed`; conteúdo HTTP validado; monitorização continua ausente por handler SSH/mutável. |
| G47 OAuth state | Aegis | `feature/g47-oauth-state` / `integration-bo-g47-aegis` | Concluída e integrada | Origem `371c0e1`; integração `c4d9165`; consumo SQLite laboratorial atómico e contrato versionado. |
| G47 extração modular | Nexus | `feature/g47-module-extraction` / `integration-bo-g47-nexus` | Concluída e integrada | Origem `ec28886`; integração `16de28f`; Resources/Domains extraídos para adapters partilhados. |
| G47 paridade | Prism | `feature/g47-parity` / `integration-bo-g47-prism` | Concluída e integrada | Origem `a84f61b` + relatório `42af79b`; integrações `4ee1c55` e `79a49ce`; 52 diferenças classificadas e evidência HTTP. |
| G46-A — auditoria independente | Seth | Thread Codex Seth; worktree G46 independente | Concluída, read-only | GO condicionado para laboratório; autorização Core GO; OAuth, identidade/sessões, bootstrap e segurança condicionados; paridade total NO-GO; publicação não avaliada/não aprovada. Reporte completo está no thread Seth. |

**Base comum confirmada:** os seis HEADs iniciais são `b4c6623bed18eb088c853282b6bdc628d2f58705`; as seis worktrees estavam limpas na criação. Sem push, publicação, CTs ou serviços reais.

**Achados G46-A encaminhados à G47:** (1) o state em cookie assinado não tem consumo atómico server-side entre callbacks concorrentes; (2) `/dashboard/domains` e monitorização/incidentes não estão disponíveis na shell modular; (3) `SESSION_REFRESH_EACH_REQUEST` difere entre os runners legacy e modular; (4) plugin instalado/desativado foi provado no Core, não no lifecycle visual do runner Dashboard; (5) não se reinstalaram as cinco wheels na auditoria e não há aprovação operacional. Estes pontos não se presumem corrigidos até testes G47 demonstrá-los.

**Validação G47:** suite consolidada `dev/test.ps1`: 701 executados, 684 aprovados, 17 ignorados, 0 falhas/erros. Comparação final: 52 deltas caminho/método/endpoint, 16 de módulos/dependências, 3 de configuração segura e `equal=false`. Os 10 testes Linux Filer e 7 Email legacy continuam pendentes.

## Estado anterior — G46 (histórico)

Atualizado pelo Inter. Base consolidada da missão: `87be179dfcf3fb9c5d36c712ebe0eb8b2791eabe`.

| Missão/frente | Responsável | Branch/worktree | Estado | Entrega/dependência |
|---|---|---|---|---|
| G46 Inter — composição e integração | Inter | `integration/g46-continuum` / `integration-bo-g46-inter` | Concluída, pronta para auditoria independente G46-A | Commit próprio `c978b6b`; G46 pronta para auditoria independente |
| G46-F — validação de autorização Core | Forge | `feature/g46-core-identity` / `integration-bo-g46-forge` | Concluída, worktree limpa | Origem `b3c9d3f`; integrado seletivamente como `d2c8e84` |
| G46-V — localização PT/EN | Vega | `feature/g46-dashboard-parity` / `integration-bo-g46-vega` | Concluída, worktree limpa | Origem `c1b623f`; port exato `9d92532`; integrado como `b95b302` |
| G46-V — catálogo comum de ferramentas de plugin | Vega | mesma worktree Vega | Concluída, worktree limpa | Origem `d473e7b`; integrado seletivamente como `55fd1ba` |
| G45-A — auditoria independente | Seth | Thread Codex Seth; worktree auditada G45 | Concluída, read-only | GO condicionado para validação laboratorial; parecer em thread, não versionado |
| G46-A — auditoria independente da candidata G46 | Seth | A atribuir pelo responsável | Pendente | Próximo passo recomendado; sem parecer ainda |
| Filer/Linux e Email legacy | Especialistas respectivos | Worktrees próprias | Pendentes nesta candidata | 10 testes Linux Filer e 7 testes Email continuam ignorados |

## Estado consolidado

- G45 mantém-se imutável na branch `integration/g45-continuum`.
- As worktrees Forge e Vega não foram escritas pelo Inter e terminaram limpas.
- Os módulos Filer, Maily, SQL-Eler e Ticker não receberam alterações nesta G46.
- Suite integrada: 678 executados, 661 aprovados, 17 ignorados, 0 falhas/erros.
- Sem push, publicação, acesso a CT ou serviço operacional.
- Bloqueios: paridade legacy/modular parcial; ausência de monitorização/incidentes no modular; schemas/ports sintéticos incompletos; state OAuth não tem consumo server-side atómico; auditoria/revogação operacional por desenhar; validação Linux Filer e Email pendente.

## Dependências para o próximo ciclo

1. Pedir auditoria read-only independente à G46 após fechar este commit.
2. Manter uma única janela por branch/worktree e congelar o SHA desta candidata para auditoria.
3. Tratar separadamente persistência/uso único do state OAuth e auditoria durável antes de alegações operacionais.
4. Executar Linux Filer e reativar testes Email apenas em ambientes sintéticos/revistos.
5. Não concluir paridade do Dashboard sem decisão e validação das rotas legacy que continuam ausentes.

## G48 — Operação Convergência

Base congelada: `integration/g47-sinfonia` em `4b6bfd8f23b9b9b1a668147c80f5a6f3d2a34cc9`.
Integração: `integration/g48-convergencia` / `integration-bo-g48-inter`.
Inventário inicial: `docs/core/G48-BASELINE-INVENTORY.json` e `.md` — 52 diferenças HTTP classificadas individualmente; 16 diferenças de composição e 3 de configuração contabilizadas separadamente.

| Frente | Branch/worktree | Âmbito exclusivo inicial | Estado |
|---|---|---|---|
| Inter | `integration/g48-convergencia` / `integration-bo-g48-inter` | composição/loader central, integração, coordenação, relatório e manifesto | concluída; candidata local, relatório e manifesto G48 versionados |
| Forge | `feature/g48-core-session` / `integration-bo-g48-forge` | `auth.py`, `core/session_lifecycle.py`, `core/legacy_identity.py`, testes de sessão G48 e relatório Forge | concluída e integrada seletivamente; worktree limpa |
| Vega | `feature/g48-dashboard-functions` / `integration-bo-g48-vega` | shell, catálogo e templates Dashboard; testes HTTP Vega | concluída e integrada seletivamente; worktree limpa |
| Aegis | `feature/g48-oauth-state` / `integration-bo-g48-aegis` | `core/oauth.py`, `core/oauth_lab.py`, contrato OAuth state e testes Aegis | concluída como capacidade laboratorial; callback operacional não ligado; worktree limpa |
| Nexus | `feature/g48-module-composition` / `integration-bo-g48-nexus` | `legacy_dashboard_composition.py`, `core/legacy_modules/**`, testes de extração | concluída; source read-only opt-in e policy Superadmin-only; worktree limpa |
| Prism | `feature/g48-http-parity` / `integration-bo-g48-prism` | `core/composition_parity.py`, `dev/compare_compositions.py`, testes/matriz de paridade G48 | concluída; captura e matriz corrigidas; worktree limpa |
| Seth | thread independente | auditoria read-only do G47 congelado | concluída: GO condicionado para laboratório; NO-GO para paridade/substituição; OAuth operacional e publicação sem aprovação |

Contrato entre frentes: Nexus documenta o factory/port de leitura sintética antes do consumo por Vega; Aegis publica primeiro o contrato `store/consume` de OAuth com binding de sessão e expiração antes de Forge o ligar ao fluxo legacy. Interfaces e ficheiros partilhados têm um único autor por janela. Todas as mudanças só são integradas pela worktree Inter após commit e revisão.

Sem push, publicação, CTs, serviços externos, credenciais ou dados reais. Os 10 testes Linux Filer e 7 Email legacy mantêm-se pendentes até execução específica.


### Parecer G47-A recebido

Seth confirmou integridade e proveniência (20 registos sem divergências), repetiu a suite (701/684/17/0) e reproduziu a paridade (52 rotas, 16 módulos, 3 configurações, `equal=false`). O probe multiprocesso SQLite sintético teve um consumidor vencedor e uma recusa, mas o callback legacy continua a injetar `SessionOAuthStateStore`; portanto OAuth state atómico ainda não está integrado operacionalmente. A extração de Resources/Domains continua dependente dos handlers legacy. Paridade total e publicação: NO-GO. Os bloqueios de OAuth ficam com Aegis (contrato/store) e Forge (ligação posterior); as rotas domínios/incidentes ficam Nexus/Vega, com providers sintéticos.

### Fecho G48 — estado final

| Frente | Branch | HEAD de origem final | Estado final |
|---|---|---|---|
| Inter | `integration/g48-convergencia` | integração local | concluída; composição, inventário, relatórios e manifesto locais; sem push/publicação |
| Forge | `feature/g48-core-session` | `920b842097a91cc8fcbe6684648a7c54b99d57fb` | concluída e integrada seletivamente; worktree limpa |
| Vega | `feature/g48-dashboard-functions` | `8aaf43e8c70c1ffa17a9a8ea94e795b9e0fe013c` | concluída e integrada seletivamente; worktree limpa |
| Aegis | `feature/g48-oauth-state` | `429b2f3b590b640c8aafa93a09c10eef0abd20d3` | concluída e integrada como capacidade de laboratório; worktree limpa |
| Nexus | `feature/g48-module-composition` | `b1c91ffffe72120e5806f820bfcd33845c83a2a3` | concluída; fonte read-only opt-in e policy Superadmin corrigida; worktree limpa |
| Prism | `feature/g48-http-parity` | `8f6680845e66295169fc9c360f21651fd7962c36` | concluída; captura corrigida, proveniência documentada, worktree limpa |
| Seth | auditoria independente G47 | read-only | concluída; GO condicionado para laboratório, NO-GO para paridade integral/substituição e sem aprovação operacional |

Integração funcional G48: `f37f6c71ccd98f09bccaccac49821173e9b6e908`. Suite final `dev/test.ps1`: 750 executados, 733 aprovados, 17 ignorados, zero falhas/erros. Captura HTTP: 75 inalterados, 3 mudanças de navegação, 2 resolvidos por conteúdo, 4 métodos montados sem conteúdo verificado e 18 recusas esperadas. Da matriz congelada de 52, ficam 16 lacunas reais, 2 revisões quick-actions/CSRF e 3 linhas de callback fora do inventário por verificar. Monitoring permanece desligado no runner normal; OAuth operacional permanece sem integração atómica.

Um primeiro resultado Prism de navegação ficou inválido devido a raiz duplicada em `PYTHONPATH`, que fazia o loader rejeitar `activity_plugin`. A causa foi corrigida sem enfraquecer o loader; o comparator final usa somente a raiz de testes Prism e a worktree central como aplicação e reproduz 75/3. Os 10 testes Linux Filer e 7 Email legacy continuam ignorados, não aprovados. Nenhum serviço, CT, conta real, Google, Stalwart, MariaDB, push ou publicação foi usado.

## Overlay G50 — Composição segura de autenticação e redução legacy

- Base congelada: candidata G49, SHA 02a30ebe63f267c4b0e40c5dbcfd2000d489cafe, branch integration/g49-continuum; não alterar G49.
- Integração G50: branch integration/g50-continuum, worktree integration-bo-g50-inter; Inter é o único escritor central.
- Worktrees de especialistas partem todas do SHA G49: Forge feature/g50-core-auth; Aegis feature/g50-oauth-state; Nexus feature/g50-client-context; Vega feature/g50-dashboard-login; Prism feature/g50-parity.
- Seth recebeu pedido read-only para auditar o SHA G49 congelado. O parecer está pendente e não equivale a GO.
- Ownership G50: Forge protege transições e preservação de sessão nas rotas Core; Aegis liga a store apenas ao fluxo lab sintético; Nexus implementa a port Core que delega para clients.py; Vega melhora o encaminhamento guest; Prism amplia a matriz de paridade auth. Não há alteração de ficheiros comuns concorrentes.
- Estado inicial G50: worktrees limpas na base comum; nenhum delta funcional integrado. Baseline herdada G49: 788 executados, 771 aprovados, 17 ignorados, zero falhas/erros.
- Sem push/deploy/publicação, CTs, serviços reais, Google, credenciais ou dados de clientes. A integração operacional do OAuth continua não autorizada.

## G56 — armazenamento substituível de preferências Dashboard

- Base G55 congelada e imutável: `29c5b5cd7a100f9d0bd5f4c3baf8270f6589808b`.
- Integração G56: `integration/g56-continuum`, worktree `integration-bo-g56-inter`; HEAD de código `418e0a6839de4debbe86e9532376be04a2d9f2ce` antes do commit final de evidência.
- Nexus separou o SQL num `DashboardPreferencesStore` injetável; Aegis cobriu concorrência/rollback/revogação; Prism comparou comportamentos legacy/Core; Inter ligou o store à composition root e corrigiu o mock G46 para a nova fronteira.
- Suite consolidada G9.3: 877 executados, 860 aprovados, 17 ignorados, zero falhas/erros. Ignorados: 10 Linux Engine/Filer e 7 Email legacy.
- Worktrees Nexus/Aegis/Prism limpas após commits; G55 não foi alterada. Relatório e manifesto G56: `docs/core/G56-I-REPORT.md` e `docs/core/G56-integration-manifest.json`.
- Limite atual: o store default continua ligado a `clients.connect`; a persistência é substituível mas ainda não fisicamente independente na composição default. Sem migrations, CTs, serviços, dados reais, push ou publicação.
- Próximo passo: congelar o SHA final e solicitar auditoria read-only Seth; iniciar G57 noutra worktree baseada nesse SHA, sem atualizar G56 durante a auditoria.
