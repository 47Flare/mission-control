# Fluxo de trabalho dos agentes — G47

## Overlay G53 — landing client Core-only

- Base G52 congelada: `ae6043d7d64a4b2db6088fd42251f64acf50bf3c`; central `integration/g53-client-journey`.
- Integradas selectivamente: Nexus `e2bd28af4ea218614633441aa9108ba7806518e5`; Prism `2810129770e07e1d0d5aaa6a7b94d24a2df4b1d7`; Aegis `4b849635c4fd61736d7302f1cf3fb4c23c517d79`. Paths sem sobreposição; nenhum alterou o portal legacy.
- Commit funcional central: `5d00714aee6b2b0cadbd46cb4175006daae538db`.
- Suite central: 827 executados, 810 aprovados, 17 ignorados, 0 falhas/erros. Não presumir paridade a partir de rota presente.
- Próximo: congelar G53, pedir auditoria Seth read-only e iniciar G54 noutra worktree a partir do SHA congelado.
- Sem OAuth operacional, Google, serviços/CTs, dados/credentials reais, migrations, workers, push ou publicação.

## Overlay G52 — candidata pronta para auditoria

- G52 parte de G51 congelada `817402c89d7f33c8f9c6f05ba83d272259642e6`; central `integration/g52-continuum`.
- Nexus, Aegis e Prism foram integrados selectivamente por commit/path/blob. Nexus final monta o blueprint Core existente no modo Core-only lab; o commit intermédio com handlers de seleção duplicados não foi copiado para a central. Prism corrigiu whitespace num commit final adicional.
- Suite central: 820 executados, 803 aprovados, 17 ignorados, zero falhas/erros. `git diff --check` passou. Os 17 ignorados continuam pendentes.
- Próxima sequência: commit final do relatório/manifesto, congelar SHA, solicitar Seth read-only; começar a G53 noutra worktree sem modificar o SHA auditado.
- Sem OAuth operacional, Google, CTs, serviços, credenciais/dados reais, migrations operacionais, workers, push, publicação ou deploy.

## Overlay G51 — consolidada; auditoria Seth pendente

- Candidata central `integration/g51-continuum`, baseada em G50 `4ef013bd65a9d59baf96711f03ad020fab8db18a`; G50 não se altera.
- Nexus, Prism e Aegis foram integrados por commits/path aprovados e byte-compare com as origens; commits de origem e integração constam em `docs/core/G51-integration-manifest.json`.
- Evidência: account selection Core por HTTP com autoridade sintética, observações HTTP de auth e OAuth state apenas no bootstrap laboratorial. Nenhum runtime/handler/policy operacional foi alterado.
- Suite consolidada `dev/test.ps1`: 814 executados, 797 aprovados, 17 ignorados, zero falhas/erros. Os 10 testes Linux Filer e 7 Email legacy permanecem não executados.
- Após congelar o SHA, Seth recebe apenas leitura independente. G52 parte desse SHA noutra worktree; nenhuma alteração posterior será feita na candidata G51.
- Sem Google, serviços reais, CTs, dados/credenciais, migrations operacionais, push, publicação ou deploy.

## Overlay G50 — composição auth e redução legacy

- Base congelada: G49 `02a30ebe63f267c4b0e40c5dbcfd2000d489cafe`; worktree central `integration-bo-g50-inter`; apenas Inter escreve na central.
- Entregas integradas selectivamente: Forge `ddf5aafcfbd2ba9cc92a370813f83976ab53245b`; Aegis `3206ec3e1fb397c9380d82279b9f4186ccc02696`; Nexus `b879080e98cf191f48dbbe5ea295b38fa7f0e94f`; Vega `1f295967ac301746d0a3e27299a1db56cc2f9cb6`; Prism `b3e159b565204498aa6088e8048bbb058de44166`.
- Os 18 paths especializados foram comparados byte a byte com os blobs dos commits de origem. Os cinco worktrees de origem terminaram limpos e foram preservados.
- A preparação da venv G50 usou CPython 3.12.14 e wheelhouse local autorizada, sem acesso ao índice. Suite central: 802/785/17/0.
- Seth auditou somente a G49 congelada: GO condicionado para desenvolvimento sintético; NO-GO para OAuth operacional, paridade total e publicação. A candidata G50 aguarda auditoria própria.
- Fronteiras mantidas: store OAuth sem wiring operacional; adapter de seleção depende de `clients.py` e não se regista automaticamente; evidência Prism é fixture sintética; 17 testes permanecem ignorados.
- Sem push, deploy/publicação, Google, CTs, serviços reais, dados de clientes ou migrations operacionais.

## Overlay G49 — Operação Libertação Total

- Base comum congelada: `3ef09db72bc3d8255c83a051ff1b9d51a9bed243` (`integration/g48-convergencia`); não alterar G48.
- Integração: `integration/g49-continuum`, worktree `integration-bo-g49-inter`; só o Inter escreve nesta worktree.
- Worktrees e ownership inicial: Forge (`feature/g49-core-identity`, identidade/backend); Vega (`feature/g49-dashboard-functions`, shell/interfaces); Aegis (`feature/g49-oauth-state`, OAuth state); Nexus (`feature/g49-module-extraction`, composição/extração); Prism (`feature/g49-http-parity`, comparador/evidência). Todas criadas exatamente no SHA base.
- Seth concluiu a auditoria G48 em read-only: integridade do manifesto 30/30; suite 750/733/17/0; GO condicionado para desenvolvimento sintético, NO-GO para paridade integral e OAuth operacional.
- Entregas concluídas e integradas seletivamente: Nexus extraiu catálogo declarativo para `core/legacy_modules/`; Prism endureceu `core/composition_parity.py`; Aegis entregou store OAuth SQLite injetada e bound à sessão, sem wiring host; Forge entregou factory de rotas Core sem editar `auth.py`/`clients.py`; Vega entregou template de login modular PT/EN.
- O Inter integrou commits revistos em `integration/g49-continuum`, preservando o relatório central do Nexus e as worktrees especializadas. As adaptações centrais ligam as rotas Core apenas quando `oauth_flow` é injetado; a seleção de conta cliente exige port explícita e não é montada com o portal legacy.
- Cada missão G49 identifica SHA-base, worktree reservada, ownership, paths autorizados/proibidos, dados sintéticos, testes e handoff; commits entregues não são reescritos. Nenhuma mensagem/resumo vale como prova sem inspeção do commit e estado Git.
- O dono da integração mantém o manifest/report, testa o delta conjunto e confirma novamente a limpeza das worktrees de origem. Qualquer alteração posterior aos commits especializados é identificada como adaptação de integração.
- Seth só recebe SHAs congelados e trabalha read-only. A próxima geração começa noutra branch/worktree depois do checkpoint congelado; parecer ausente não equivale a GO.
- Limites: sem push/publicação/deploy, CTs/Proxmox/rede, serviços reais, credenciais/dados de clientes, Google real, migrations operacionais ou alterações de infraestrutura. A store OAuth server-side não foi ligada a `auth.py`; rotas client login só são montadas com port de conta explícita; continuam 17 testes ignorados e lacunas de paridade.

## Princípios comuns

## Overlay da Operação Sinfonia

- Base única das seis frentes: `b4c6623bed18eb088c853282b6bdc628d2f58705` (`integration/g46-continuum`).
- Integração: `integration/g47-sinfonia`, `C:\Users\Montas\Documents\47flare\worktrees\integration-bo-g47-inter`.
- Forge: `feature/g47-core-identity`, `C:\Users\Montas\Documents\47flare\worktrees\integration-bo-g47-forge`.
- Vega: `feature/g47-dashboard-functional`, `C:\Users\Montas\Documents\47flare\worktrees\integration-bo-g47-vega`.
- Aegis: `feature/g47-oauth-state`, `C:\Users\Montas\Documents\47flare\worktrees\integration-bo-g47-aegis`.
- Nexus: `feature/g47-module-extraction`, `C:\Users\Montas\Documents\47flare\worktrees\integration-bo-g47-nexus`.
- Prism: `feature/g47-parity`, `C:\Users\Montas\Documents\47flare\worktrees\integration-bo-g47-prism`.
- Todos os HEADs foram criados exatamente na base G46; cada especialista altera apenas a sua worktree e os ficheiros atribuídos. O Inter é o único escritor de `docs/coordination/ACTIVE_MISSIONS.md` e `docs/coordination/AGENT_WORKFLOW.md` nesta missão.
- Fronteiras: Forge owns `auth.py` e adapters/identidade Core; Aegis owns `core/oauth_lab.py`, contrato OAuth state e testes próprios; Vega owns shell/templates e testes Dashboard; Nexus owns `legacy_dashboard_composition.py` e extração em `core/legacy_modules/**`; Prism owns comparador e testes/matriz de paridade. Alterações fora da fronteira exigem comunicação e acordo antes de editar.
- Interface partilhada OAuth permanece provider-neutral: `OAuthStateStore.store(state, nonce)` e `consume(state) -> nonce | None`, injetada no `CoreOAuthFlow`. Aegis não altera `core/oauth.py`; Forge não usa fallback de state em cookie/sessão para o fluxo que pretende tornar concorrente-seguro. Nenhuma frente ativa Google ou serviços reais.
- Seth audita a G46 congelada, não a G47. Correções aplicáveis serão tratadas na G47 pela frente dona do ficheiro e só depois da reprodução/revisão.
- Cada entrega exige commits locais, caminhos alterados, testes/resultados, limitações e worktree limpa. Não fazer push, publicação, deploy, acesso a CT ou alterações operacionais.

## Histórico de coordenação G46

## Princípios

- Cada agente trabalha numa branch e worktree exclusiva, com SHA-base completo registado antes da escrita.
- Só o Inter altera a branch/worktree de integração. Especialistas entregam commits locais, relatório, lista de ficheiros, testes e limitações.
- Uma tarefa deve declarar objetivo, base, branch/caminho, ficheiros permitidos e proibidos, testes, critério de aceitação e restrições operacionais.
- Um ficheiro partilhado tem um único escritor por janela. Dependências são comunicadas antes de abrir outra frente que possa alterá-lo.
- O integrador revê deltas e hashes, incorpora commits seletivamente e executa a suite conjunta. Não se usa merge automático de branches históricas.
- A coordenação fica em mensagens e documentos versionados; não se cria serviço ou base de dados de coordenação.

## Papéis

| Agente | Responsabilidade | Regra de separação |
|---|---|---|
| Inter | Core de composição, paridade, integração e estado consolidado | Único escritor na branch de integração |
| Forge | Core, autenticação, identidade, sessões, OAuth e backend | Não altera shell/templates/pesquisa/catálogo do Vega |
| Vega | Dashboard, templates, navegação, pesquisa, catálogo, pins e localização | Não altera identidade/OAuth/sessões do Forge |
| Filer | Gestor de ficheiros, confinamento, HMAC e transporte | Não ativa leitura/escrita operacional sem missão própria |
| Maily | Email, settings e integração Stalwart | Operações reais permanecem fechadas sem autorização própria |
| SQL-Eler | SQL, autorização e providers | Providers operacionais permanecem desligados sem autorização própria |
| Ticker | Gateway de Tickets e transporte de correio | Workers e transportes reais continuam desligados |
| Terra | Infraestrutura e laboratórios autorizados | Não toca em CT/rede/serviços fora do âmbito explícito |
| Seth | Auditoria independente e segurança | Read-only durante auditorias; não desenvolve a candidata que audita |

## G46 confirmado

- Base comum de todas as frentes: `87be179dfcf3fb9c5d36c712ebe0eb8b2791eabe`.
- Integração: `integration/g46-continuum`, `C:\Users\Montas\Documents\47flare\worktrees\integration-bo-g46-inter`.
- Forge: `feature/g46-core-identity`, `C:\Users\Montas\Documents\47flare\worktrees\integration-bo-g46-forge`.
- Vega: `feature/g46-dashboard-parity`, `C:\Users\Montas\Documents\47flare\worktrees\integration-bo-g46-vega`.
- Seth auditou a G45-A em modo read-only e terminou com GO condicionado laboratorial.

## Capacidade nativa de coordenação

**CONFIRMADO:** listas de projetos/conversas, mensagens para conversas Codex existentes, leitura de respostas, consulta de estado e espera por conclusão foram usadas. As tarefas Forge e Vega foram executadas e devolvidas com commits, não ficaram apenas em prompts preparados.

**Limitação:** o projeto Codex “47Flare BO” está registado na pasta raiz `Documents\47flare`, que não é Git. A worktree foi criada explicitamente com Git no repositório de worktrees sob `Documents\47flare\worktrees`. Os agentes especializados criaram as suas próprias branches/worktrees seguindo caminhos e SHAs definidos. Não foi criado mecanismo externo nem se presumiu que uma mensagem, por si só, significasse conclusão: cada entrega foi confirmada pelo estado da conversa e pelo Git.

## Handoff obrigatório

Cada entrega comunica: nome do agente, branch, caminho da worktree, SHA-base, HEAD final, commits, caminhos, testes executados/resultados, trabalho não commitado, dependências, riscos e ações proibidas. O Inter regista a situação em `ACTIVE_MISSIONS.md` e atualiza o manifesto consolidado após integrar.

## G48 confirmado — Operação Convergência

- Base comum congelada: `4b6bfd8f23b9b9b1a668147c80f5a6f3d2a34cc9` (`integration/g47-sinfonia`). Não alterar G47.
- Integração: `integration/g48-convergencia`, `integration-bo-g48-inter`.
- Forge: `feature/g48-core-session`, `integration-bo-g48-forge`.
- Vega: `feature/g48-dashboard-functions`, `integration-bo-g48-vega`.
- Aegis: `feature/g48-oauth-state`, `integration-bo-g48-aegis`.
- Nexus: `feature/g48-module-composition`, `integration-bo-g48-nexus`.
- Prism: `feature/g48-http-parity`, `integration-bo-g48-prism`.
- Todas as seis worktrees G48 foram criadas limpas exatamente no SHA congelado G47. O Inter é o único escritor da coordenação e da branch de integração.
- Inventário preliminar antes da delegação: 52 diferenças HTTP individualizadas em `docs/core/G48-BASELINE-INVENTORY.*`; as 16 diferenças de composição e 3 de configuração são métricas separadas.
- Forge: `auth.py`, lifecycle/identidade de sessão e testes G48 correspondentes. Não altera os ficheiros Aegis nem a shell.
- Aegis: `core/oauth.py`, `core/oauth_lab.py`, contrato e testes de state OAuth. Não altera `auth.py`/`core/legacy_identity.py`; entrega primeiro a interface de binding de sessão/expiração.
- Nexus: `legacy_dashboard_composition.py`, `core/legacy_modules/**` e testes de extração. Não altera `auth.py` nem shell. Publica contrato do factory/port sintético antes de Vega depender dele.
- Vega: shell, catálogo, templates e testes Dashboard; não altera autenticação, sessão, OAuth ou módulos extraídos.
- Prism: comparador, matriz e testes de paridade; não modifica handlers nem afrouxa policies/fixtures.
- Integração incremental só a partir de commits revistos. Nenhuma mensagem significa conclusão sem confirmação por Git e testes.
- Seth audita G47 congelada em thread independente; resultados serão tratados como evidência quando disponíveis, sem suspender trabalho independente.
- Limites: sem push/publicação/CTs/serviços reais/Google/Stalwart/MariaDB/migrations reais/credenciais. Testes Linux Filer (10) e Email legacy (7) continuam pendentes.


### Parecer G47-A recebido

Seth confirmou integridade e proveniência (20 registos sem divergências), repetiu a suite (701/684/17/0) e reproduziu a paridade (52 rotas, 16 módulos, 3 configurações, `equal=false`). O probe multiprocesso SQLite sintético teve um consumidor vencedor e uma recusa, mas o callback legacy continua a injetar `SessionOAuthStateStore`; portanto OAuth state atómico ainda não está integrado operacionalmente. A extração de Resources/Domains continua dependente dos handlers legacy. Paridade total e publicação: NO-GO. Os bloqueios de OAuth ficam com Aegis (contrato/store) e Forge (ligação posterior); as rotas domínios/incidentes ficam Nexus/Vega, com providers sintéticos.

## Fecho confirmado — G48 Operação Convergência

- Base imutável: `4b6bfd8f23b9b9b1a668147c80f5a6f3d2a34cc9`; integração exclusiva `integration/g48-convergencia`.
- Entregas especialistas verificadas por commit e worktree: Forge `920b842097a91cc8fcbe6684648a7c54b99d57fb`; Vega `8aaf43e8c70c1ffa17a9a8ea94e795b9e0fe013c`; Aegis `429b2f3b590b640c8aafa93a09c10eef0abd20d3`; Nexus `b1c91ffffe72120e5806f820bfcd33845c83a2a3`; Prism `8f6680845e66295169fc9c360f21651fd7962c36`. Todos os cinco worktrees especializadas foram confirmadas limpas no fecho.
- O Inter integrou seletivamente: sessão; source de monitoring somente read-only com opt-in laboratorial e policy Superadmin; adapter OAuth state só de laboratório; shell/templates; comparador e fixtures sanitizadas.
- Suite final: 750/733/17/0. Baseline G47: 701/684/17/0. Os 17 ignorados permanecem separados e pendentes.
- Redução funcional demonstrada: dois GET (domínios e detalhe de incidente) com HTTP 200 e conteúdo sintético para Superadmin. Clientes/delegados recebem 403, também quando possuem grant genérico `monitoring:view`; quatro HEAD/OPTIONS não contam como features.
- Paridade total permanece `equal=false`; 16 lacunas reais, duas revisões de quick-actions/CSRF e três callback routes adicionais continuam pendentes/não verificadas. OAuth operational não recebe a store atómica e nenhuma funcionalidade operacional foi ativada.
- A primeira medição Prism com raiz duplicada em `PYTHONPATH` provocou rejeição segura da origem duplicada de `activity_plugin`; medição corrigida e reproduzida com 75 inalterados, 3 mudanças de navegação, 2 resolvidos, 4 métodos sem conteúdo verificado e 18 recusas esperadas.
- Commit funcional central: `f37f6c71ccd98f09bccaccac49821173e9b6e908`; relatório/manifesto/coordenação são commit documental posterior. Sem push, publicação, CTs ou serviços reais.

## Overlay G50 — trabalho em paralelo

- Base comum: 02a30ebe63f267c4b0e40c5dbcfd2000d489cafe. G48 e G49 permanecem imutáveis.
- O Inter mantém a worktree integration-bo-g50-inter como único escritor central.
- Forge trabalha apenas nas rotas Core e testes de sessão/autenticação.
- Aegis trabalha apenas no bootstrap Core lab e store OAuth sintética.
- Nexus trabalha apenas na nova port de seleção de conta e respetivos testes.
- Vega trabalha apenas na shell/template modular e respetivos testes.
- Prism trabalha apenas no comparador/evidência de paridade e respetivos testes.
- Seth recebe exclusivamente o SHA congelado G49 para auditoria read-only; não altera a candidata.
- Nenhum agente altera a worktree de outro; cada entrega exige commit, paths, testes e worktree limpa. Integração seletiva apenas após revisão.
- Bloqueios operacionais: sem Google, serviços, CTs, dados reais, migrations operacionais, push ou publicação.
